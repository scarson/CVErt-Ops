// ABOUTME: Integration tests for SSO connection CRUD handlers.
// ABOUTME: Tests enterprise tier gating, owner-only RBAC, secret encryption/masking, and domain management.
package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ── SSO HTTP helpers ─────────────────────────────────────────────────────────

func newSSOServer(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server) {
	t.Helper()
	srv, ts := newRegisterServer(t, db, "open")
	// Set an SSO encryption key (32 bytes hex-encoded = 64 hex chars).
	srv.cfg.SSOEncryptionKey = hex.EncodeToString([]byte("12345678901234567890123456789012"))
	return srv, ts
}

func doCreateSSO(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/sso", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("create SSO: %v", err)
	}
	return resp
}

func doGetSSO(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/sso", nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("get SSO: %v", err)
	}
	return resp
}

func doPatchSSO(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, ts.URL+"/api/v1/orgs/"+orgID+"/sso", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("patch SSO: %v", err)
	}
	return resp
}

func doDeleteSSO(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, ts.URL+"/api/v1/orgs/"+orgID+"/sso", nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("delete SSO: %v", err)
	}
	return resp
}

func doPutSSODomains(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, ts.URL+"/api/v1/orgs/"+orgID+"/sso/domains", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("put SSO domains: %v", err)
	}
	return resp
}

// ── Tests ────────────────────────────────────────────────────────────────────

// TestSSOConnection_CreateWithoutScopesUsesDefaults verifies that a create body
// that omits scopes stores the default scopes, as the spec documents.
func TestSSOConnection_CreateWithoutScopesUsesDefaults(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-default-scopes@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-default-scopes@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	createBody := `{"display_name":"Acme IdP","issuer_url":"https://idp.acme.com","client_id":"acme-client","client_secret":"super-secret"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create: got %d, want 201. Body: %s", resp.StatusCode, body)
	}
	var created struct {
		Scopes []string `json:"scopes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	want := []string{"openid", "profile", "email"}
	if !slices.Equal(created.Scopes, want) {
		t.Errorf("scopes = %v, want %v", created.Scopes, want)
	}
}

func TestSSOConnection_CRUD(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-owner@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-owner@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)

	// Set enterprise tier (SSO is enterprise-only).
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// CREATE
	createBody := `{"display_name":"Acme IdP","issuer_url":"https://idp.acme.com","client_id":"acme-client","client_secret":"super-secret","scopes":["openid","email"]}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create: got %d, want 201. Body: %s", resp.StatusCode, body)
	}
	var created map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created["display_name"] != "Acme IdP" {
		t.Errorf("display_name = %v, want Acme IdP", created["display_name"])
	}

	// GET — secret must be masked.
	resp2 := doGetSSO(t, ctx, ts, token, reg.OrgID)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("get: got %d, want 200. Body: %s", resp2.StatusCode, body)
	}
	var got map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if got["client_secret"] != "***" {
		t.Errorf("client_secret = %v, want '***' (masked)", got["client_secret"])
	}
	if got["display_name"] != "Acme IdP" {
		t.Errorf("display_name = %v, want Acme IdP", got["display_name"])
	}

	// PATCH
	patchBody := `{"display_name":"Updated IdP","enabled":true}`
	resp3 := doPatchSSO(t, ctx, ts, token, reg.OrgID, patchBody)
	defer resp3.Body.Close() //nolint:errcheck,gosec // G104
	if resp3.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp3.Body)
		t.Fatalf("patch: got %d, want 200. Body: %s", resp3.StatusCode, body)
	}
	var patched map[string]any
	if err := json.NewDecoder(resp3.Body).Decode(&patched); err != nil {
		t.Fatalf("decode patch: %v", err)
	}
	if patched["display_name"] != "Updated IdP" {
		t.Errorf("display_name = %v, want Updated IdP", patched["display_name"])
	}
	if patched["enabled"] != true {
		t.Errorf("enabled = %v, want true", patched["enabled"])
	}

	// DELETE
	resp4 := doDeleteSSO(t, ctx, ts, token, reg.OrgID)
	defer resp4.Body.Close() //nolint:errcheck,gosec // G104
	if resp4.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp4.Body)
		t.Fatalf("delete: got %d, want 204. Body: %s", resp4.StatusCode, body)
	}

	// GET after delete — should be 404.
	resp5 := doGetSSO(t, ctx, ts, token, reg.OrgID)
	defer resp5.Body.Close() //nolint:errcheck,gosec // G104
	if resp5.StatusCode != http.StatusNotFound {
		t.Errorf("get after delete: got %d, want 404", resp5.StatusCode)
	}
}

// TestCreateSSO_LocationHeader verifies that the 201 Location header names the
// org's single SSO connection resource, which GET answers.
func TestCreateSSO_LocationHeader(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-location@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-location@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	createBody := `{"display_name":"Acme IdP","issuer_url":"https://idp.acme.com","client_id":"acme-client","client_secret":"super-secret","scopes":["openid","email"]}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create: got %d, want 201. Body: %s", resp.StatusCode, body)
	}

	want := "/api/v1/orgs/" + reg.OrgID + "/sso"
	if loc := resp.Header.Get("Location"); loc != want {
		t.Fatalf("Location = %q, want %q", loc, want)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+want, nil)
	req.Header.Set("Cookie", "access_token="+token)
	getResp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("get Location: %v", err)
	}
	defer getResp.Body.Close() //nolint:errcheck,gosec // G104
	if getResp.StatusCode != http.StatusOK {
		t.Errorf("GET Location: got %d, want 200", getResp.StatusCode)
	}
}

func TestSSOConnection_TierGating(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-free@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-free@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Org defaults to "free" tier — SSO should be blocked.
	createBody := `{"display_name":"Test","issuer_url":"https://idp.test.com","client_id":"c","client_secret":"s"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("non-enterprise create: got %d, want 403. Body: %s", resp.StatusCode, body)
	}
}

func TestSSOConnection_RBAC(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	// Owner creates org.
	reg := doRegister(t, ctx, ts, "sso-rbac-owner@example.com", "test-password-1234")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Create a member (non-owner) in the same org.
	memberReg := doRegister(t, ctx, ts, "sso-rbac-member@example.com", "test-password-1234")
	// Move member to the owner's org.
	memberID := mustParseUUID(t, memberReg.UserID)
	if err := db.CreateOrgMember(ctx, orgID, memberID, "member"); err != nil {
		t.Fatalf("create org member: %v", err)
	}
	// Log in as member.
	memberLogin := doLogin(t, ctx, ts, "sso-rbac-member@example.com", "test-password-1234")
	defer memberLogin.Body.Close() //nolint:errcheck,gosec // G104
	memberToken := cookieValue(memberLogin, "access_token")

	// Member should get 403 on SSO create (owner-only).
	createBody := `{"display_name":"Test","issuer_url":"https://idp.test.com","client_id":"c","client_secret":"s"}`
	resp := doCreateSSO(t, ctx, ts, memberToken, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Errorf("member create SSO: got %d, want 403. Body: %s", resp.StatusCode, body)
	}
}

func TestSSOConnection_SecretEncrypted(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-enc@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-enc@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	createBody := `{"display_name":"EncTest","issuer_url":"https://idp.enc.com","client_id":"enc-client","client_secret":"my-cleartext-secret"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create: got %d. Body: %s", resp.StatusCode, body)
	}

	// Verify the DB value is NOT the cleartext secret.
	conn, err := db.GetSSOConnection(ctx, orgID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	if string(conn.ClientSecretEnc) == "my-cleartext-secret" {
		t.Fatal("client_secret_enc in DB is plaintext — expected encrypted bytes")
	}
	if len(conn.ClientSecretEnc) == 0 {
		t.Fatal("client_secret_enc is empty")
	}
}

// TestPatchSSO_MetadataEditKeepsSecretWrittenMeanwhile covers a metadata-only
// PATCH that arrives while another writer is changing the secret (key rotation, for
// example). A test transaction locks the row, the PATCH blocks on the lock, the
// transaction replaces client_secret_enc and commits. The stored secret is the
// replacement, not the ciphertext the row held when the PATCH arrived.
func TestPatchSSO_MetadataEditKeepsSecretWrittenMeanwhile(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-patch-lock@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-patch-lock@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID,
		`{"display_name":"LockTest","issuer_url":"https://idp.lock.com","client_id":"lock-client","client_secret":"first-secret"}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create: got %d. Body: %s", resp.StatusCode, body)
	}

	key, err := srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	replacement, err := crypto.Encrypt(key, []byte("rotated-secret"), orgID[:])
	if err != nil {
		t.Fatalf("encrypt replacement: %v", err)
	}

	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM sso_connections WHERE org_id = $1 FOR UPDATE", orgID); err != nil {
		t.Fatalf("lock connection: %v", err)
	}

	type patchResult struct {
		status int
		body   string
		err    error
	}
	patched := make(chan patchResult, 1)
	patchFinished := make(chan struct{})
	go func() {
		defer close(patchFinished)
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, ts.URL+"/api/v1/orgs/"+reg.OrgID+"/sso",
			bytes.NewBufferString(`{"display_name":"Renamed"}`))
		if err != nil {
			patched <- patchResult{err: err}
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "access_token="+token)
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			patched <- patchResult{err: err}
			return
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		body, _ := io.ReadAll(resp.Body)
		patched <- patchResult{status: resp.StatusCode, body: string(body)}
	}()

	db.WaitForLockWait(t, ctx, "GetSSOConnectionForUpdate", patchFinished)
	if _, err := tx.ExecContext(ctx, "UPDATE sso_connections SET client_secret_enc = $1 WHERE org_id = $2", replacement, orgID); err != nil {
		t.Fatalf("replace secret: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case r := <-patched:
		if r.err != nil || r.status != http.StatusOK {
			t.Fatalf("metadata patch = (%d, %v). Body: %s", r.status, r.err, r.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("PATCH did not return after the locking transaction committed")
	}

	got, err := db.GetSSOConnection(ctx, orgID)
	if err != nil || got == nil {
		t.Fatalf("GetSSOConnection = (%v, %v)", got, err)
	}
	if !bytes.Equal(got.ClientSecretEnc, replacement) {
		t.Error("client_secret_enc is not the replacement written while the PATCH waited")
	}
	if got.DisplayName != "Renamed" {
		t.Errorf("display_name = %q, want Renamed", got.DisplayName)
	}
}

// TestPatchSSO_ClientSecret covers both secret branches of PATCH: a body without
// client_secret leaves the stored ciphertext unchanged, and a body with one stores
// it encrypted under the current key, bound to the org.
func TestPatchSSO_ClientSecret(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-patch-secret@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-patch-secret@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID,
		`{"display_name":"PatchSecret","issuer_url":"https://idp.patch.com","client_id":"patch-client","client_secret":"first-secret"}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create: got %d. Body: %s", resp.StatusCode, body)
	}
	before, err := db.GetSSOConnection(ctx, orgID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}

	resp2 := doPatchSSO(t, ctx, ts, token, reg.OrgID, `{"display_name":"Renamed"}`)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("metadata patch: got %d. Body: %s", resp2.StatusCode, body)
	}
	afterMetadata, err := db.GetSSOConnection(ctx, orgID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	if !bytes.Equal(afterMetadata.ClientSecretEnc, before.ClientSecretEnc) {
		t.Error("metadata-only patch changed client_secret_enc")
	}
	if afterMetadata.DisplayName != "Renamed" {
		t.Errorf("display_name = %q, want Renamed", afterMetadata.DisplayName)
	}

	resp3 := doPatchSSO(t, ctx, ts, token, reg.OrgID, `{"client_secret":"second-secret"}`)
	defer resp3.Body.Close() //nolint:errcheck,gosec // G104
	if resp3.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp3.Body)
		t.Fatalf("secret patch: got %d. Body: %s", resp3.StatusCode, body)
	}
	afterSecret, err := db.GetSSOConnection(ctx, orgID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	key, err := srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	plain, err := crypto.Decrypt(key, afterSecret.ClientSecretEnc, orgID[:])
	if err != nil {
		t.Fatalf("decrypt stored secret: %v", err)
	}
	if string(plain) != "second-secret" {
		t.Errorf("stored secret = %q, want second-secret", plain)
	}
}

func TestSSOConnection_UniquePerOrg(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-uniq@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-uniq@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	createBody := `{"display_name":"First","issuer_url":"https://idp1.com","client_id":"c1","client_secret":"s1"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first create: got %d", resp.StatusCode)
	}

	// Second create should fail.
	createBody2 := `{"display_name":"Second","issuer_url":"https://idp2.com","client_id":"c2","client_secret":"s2"}`
	resp2 := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody2)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("second create: got %d, want 409", resp2.StatusCode)
	}
}

// ── Discover endpoint tests ──────────────────────────────────────────────────

// setupSSOWithDomains creates an enterprise org with an enabled SSO connection and domains.
// Returns the org owner's access token and org ID.
func setupSSOWithDomains(t *testing.T, db *testutil.TestDB, srv *Server, ts *httptest.Server, email string, domains []string, enabled bool) (token, orgID string) {
	t.Helper()
	ctx := context.Background()
	reg := doRegister(t, ctx, ts, email, "test-password-1234")
	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token = cookieValue(loginResp, "access_token")
	orgID = reg.OrgID
	if orgID == "" { // only the first user gets an org by registering
		created := doCreateOrg(t, ctx, ts, token, "Org of "+email)
		defer created.Body.Close() //nolint:errcheck,gosec // G104
		var org struct {
			OrgID string `json:"org_id"`
		}
		if err := json.NewDecoder(created.Body).Decode(&org); err != nil || created.StatusCode != http.StatusCreated {
			t.Fatalf("create org: got %d (%v), want 201", created.StatusCode, err)
		}
		orgID = org.OrgID
	}

	oid := mustParseUUID(t, orgID)
	if err := db.UpdateOrgTier(ctx, oid, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(oid)

	enabledStr := "false"
	if enabled {
		enabledStr = "true"
	}
	createBody := `{"display_name":"Test IdP","issuer_url":"https://idp.test.com","client_id":"c","client_secret":"s","enabled":` + enabledStr + `}`
	resp := doCreateSSO(t, ctx, ts, token, orgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create SSO: got %d. Body: %s", resp.StatusCode, body)
	}

	if len(domains) > 0 {
		domainsJSON, _ := json.Marshal(domains)
		domainBody := `{"domains":` + string(domainsJSON) + `}`
		resp2 := doPutSSODomains(t, ctx, ts, token, orgID, domainBody)
		defer resp2.Body.Close() //nolint:errcheck,gosec // G104
		if resp2.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp2.Body)
			t.Fatalf("put domains: got %d. Body: %s", resp2.StatusCode, body)
		}
	}
	return token, orgID
}

func doDiscover(t *testing.T, ctx context.Context, ts *httptest.Server, email string) *http.Response {
	t.Helper()
	body := `{"email":"` + email + `"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/discover", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return resp
}

func TestDiscover_MatchingDomain(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	setupSSOWithDomains(t, db, srv, ts, "disc-owner@example.com", []string{"acme.com"}, true)

	resp := doDiscover(t, ctx, ts, " user@acme.com ")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("discover: got %d. Body: %s", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["display_name"] != "Test IdP" {
		t.Errorf("display_name = %v, want Test IdP", got["display_name"])
	}
	if got["connection_id"] == nil || got["connection_id"] == "" {
		t.Errorf("connection_id missing")
	}
}

func TestDiscover_UnknownDomain(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newSSOServer(t, db)

	resp := doDiscover(t, ctx, ts, "user@nonexistent.com")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("discover: got %d. Body: %s", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// No SSO configured — response should not have connection_id.
	if got["connection_id"] != nil && got["connection_id"] != "" {
		t.Errorf("expected empty result for unknown domain, got connection_id=%v", got["connection_id"])
	}
}

func TestDiscover_DisabledConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	// Set up SSO but leave it disabled.
	setupSSOWithDomains(t, db, srv, ts, "disc-disabled@example.com", []string{"disabled.com"}, false)

	resp := doDiscover(t, ctx, ts, "user@disabled.com")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("discover: got %d. Body: %s", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Disabled connection — should not be returned.
	if got["connection_id"] != nil && got["connection_id"] != "" {
		t.Errorf("expected no result for disabled connection, got connection_id=%v", got["connection_id"])
	}
}

// ── Email domain tests ──────────────────────────────────────────────────────

func TestSSOEmailDomain_PutAndCascade(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-domain@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-domain@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Create connection first.
	createBody := `{"display_name":"Domain","issuer_url":"https://idp.dom.com","client_id":"c","client_secret":"s"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d", resp.StatusCode)
	}

	// PUT domains.
	domainBody := `{"domains":["acme.com","acme.org"]}`
	resp2 := doPutSSODomains(t, ctx, ts, token, reg.OrgID, domainBody)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("put domains: got %d. Body: %s", resp2.StatusCode, body)
	}

	// GET should include domains.
	resp3 := doGetSSO(t, ctx, ts, token, reg.OrgID)
	defer resp3.Body.Close() //nolint:errcheck,gosec // G104
	var got map[string]any
	if err := json.NewDecoder(resp3.Body).Decode(&got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	domains, ok := got["domains"].([]any)
	if !ok {
		t.Fatalf("domains field missing or wrong type: %v", got["domains"])
	}
	if len(domains) != 2 {
		t.Errorf("domains count = %d, want 2", len(domains))
	}

	// Delete connection — domains should cascade.
	resp4 := doDeleteSSO(t, ctx, ts, token, reg.OrgID)
	defer resp4.Body.Close() //nolint:errcheck,gosec // G104
	if resp4.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: got %d", resp4.StatusCode)
	}
}

func TestDiscover_RateLimited(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newSSOServer(t, db)
	ctx := context.Background()

	// Rate limiter: 10/min burst=10. Send 11 rapid requests to trip the limiter.
	for i := 1; i <= 11; i++ {
		resp := doDiscover(t, ctx, ts, "probe@unknown.com")
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if i <= 10 {
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("request %d: got %d, want 200", i, resp.StatusCode)
			}
		} else {
			if resp.StatusCode != http.StatusTooManyRequests {
				t.Errorf("request %d: got %d, want 429", i, resp.StatusCode)
			}
		}
	}
}

func TestSSODomains_ValidatesFormat(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	token, orgID := setupSSOWithDomains(t, db, srv, ts, "sso-valdomain@example.com", nil, true)

	// Empty domain string after trim should be rejected.
	resp := doPutSSODomains(t, ctx, ts, token, orgID, `{"domains":["  "]}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("empty domain: got %d, want 422", resp.StatusCode)
	}

	// Domain without a dot should be rejected.
	resp2 := doPutSSODomains(t, ctx, ts, token, orgID, `{"domains":["nodot"]}`)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("no-dot domain: got %d, want 422", resp2.StatusCode)
	}

	// Domain with space should be rejected.
	resp3 := doPutSSODomains(t, ctx, ts, token, orgID, `{"domains":["a b.com"]}`)
	defer resp3.Body.Close() //nolint:errcheck,gosec // G104
	if resp3.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("space domain: got %d, want 422", resp3.StatusCode)
	}
}

func TestSSODomains_RFC1035Labels(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	token, orgID := setupSSOWithDomains(t, db, srv, ts, "sso-rfc@example.com", nil, true)

	badDomains := []struct {
		name   string
		domain string
	}{
		{"leading dot", ".example.com"},
		{"trailing dot (bare)", "example.com."},
		{"double dot", "a..b.com"},
		{"empty label", "a. .com"},
		{"label too long", strings.Repeat("a", 64) + ".com"},
		{"leading hyphen in label", "-bad.com"},
		{"trailing hyphen in label", "bad-.com"},
		{"underscore in label", "bad_label.com"},
		{"non-ascii character", "b\xc3\xa4d.com"},
	}

	for _, tt := range badDomains {
		t.Run(tt.name, func(t *testing.T) {
			body := `{"domains":["` + tt.domain + `"]}`
			resp := doPutSSODomains(t, ctx, ts, token, orgID, body)
			resp.Body.Close() //nolint:errcheck,gosec
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("%s (%q): got %d, want 422", tt.name, tt.domain, resp.StatusCode)
			}
		})
	}

	// Valid domains should still be accepted.
	goodDomains := []string{"example.com", "sub.example.com", "a-b.example.com", "x.io"}
	for _, d := range goodDomains {
		body := `{"domains":["` + d + `"]}`
		resp := doPutSSODomains(t, ctx, ts, token, orgID, body)
		resp.Body.Close() //nolint:errcheck,gosec
		if resp.StatusCode != http.StatusOK {
			t.Errorf("valid domain %q: got %d, want 200", d, resp.StatusCode)
		}
	}
}

// ── Input validation ─────────────────────────────────────────────────────────

func TestDiscover_InputValidation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newSSOServer(t, db)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"invalid JSON", "{bad", http.StatusBadRequest},
		{"empty email", `{"email":""}`, http.StatusUnprocessableEntity},
		{"whitespace email", `{"email":"  "}`, http.StatusUnprocessableEntity},
		{"no at sign", `{"email":"nope"}`, http.StatusUnprocessableEntity},
		{"nothing after at", `{"email":"user@"}`, http.StatusUnprocessableEntity},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/discover",
				bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
			if err != nil {
				t.Fatalf("discover: %v", err)
			}
			resp.Body.Close() //nolint:errcheck,gosec
			if resp.StatusCode != tt.want {
				t.Errorf("%s: got %d, want %d", tt.name, resp.StatusCode, tt.want)
			}
		})
	}
}

func TestCreateSSO_FieldValidation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-val@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-val@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	tests := []struct {
		name string
		body string
		want int
	}{
		{"invalid JSON", "{bad", http.StatusBadRequest},
		{"empty display_name", `{"display_name":"","issuer_url":"https://x","client_id":"c","client_secret":"s"}`, http.StatusUnprocessableEntity},
		{"empty issuer_url", `{"display_name":"N","issuer_url":"","client_id":"c","client_secret":"s"}`, http.StatusUnprocessableEntity},
		{"empty client_id", `{"display_name":"N","issuer_url":"https://x","client_id":"","client_secret":"s"}`, http.StatusUnprocessableEntity},
		{"empty client_secret", `{"display_name":"N","issuer_url":"https://x","client_id":"c","client_secret":""}`, http.StatusUnprocessableEntity},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, tt.body)
			resp.Body.Close() //nolint:errcheck,gosec
			if resp.StatusCode != tt.want {
				t.Errorf("%s: got %d, want %d", tt.name, resp.StatusCode, tt.want)
			}
		})
	}
}

func TestPatchSSO_NoConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-pnc@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-pnc@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// PATCH without creating a connection first → 404.
	resp := doPatchSSO(t, ctx, ts, token, reg.OrgID, `{"display_name":"X"}`)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("patch no connection: got %d, want 404", resp.StatusCode)
	}
}

func TestPutSSODomains_NoConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-dnc@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-dnc@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// PUT domains without creating a connection first → 404.
	resp := doPutSSODomains(t, ctx, ts, token, reg.OrgID, `{"domains":["example.com"]}`)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("put domains no connection: got %d, want 404", resp.StatusCode)
	}
}

func TestSSODomains_AdditionalValidation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	token, orgID := setupSSOWithDomains(t, db, srv, ts, "sso-dav@example.com", nil, false)

	// Domain > 253 characters.
	longDomain := strings.Repeat("a", 250) + ".com"
	resp := doPutSSODomains(t, ctx, ts, token, orgID, `{"domains":["`+longDomain+`"]}`)
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("long domain: got %d, want 422", resp.StatusCode)
	}

	// Uppercase domain should be normalized (accepted, stored as lowercase).
	resp2 := doPutSSODomains(t, ctx, ts, token, orgID, `{"domains":["UPPER.COM"]}`)
	defer resp2.Body.Close() //nolint:errcheck,gosec
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("uppercase domain: got %d, want 200", resp2.StatusCode)
	}
	// GET should return lowercase.
	getResp := doGetSSO(t, ctx, ts, token, orgID)
	defer getResp.Body.Close() //nolint:errcheck,gosec
	var ssoData ssoResponse
	json.NewDecoder(getResp.Body).Decode(&ssoData) //nolint:errcheck,gosec
	if len(ssoData.Domains) != 1 || ssoData.Domains[0].Domain != "upper.com" {
		t.Errorf("domain not normalized to lowercase: got %v", ssoData.Domains)
	}
}

// ── OIDC provider cache eviction ─────────────────────────────────────────────

func TestPatchSSO_EvictsOIDCProviderCache(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-evict@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-evict@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Create SSO connection with issuer A.
	body := `{"display_name":"Evict IdP","issuer_url":"https://idp-a.example.com","client_id":"test","client_secret":"secret","enabled":false}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, body)
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", resp.StatusCode)
	}

	// Simulate a cached OIDC provider for issuer A.
	srv.oidcProviders.add("https://idp-a.example.com", &oidc.Provider{})

	// PATCH to change issuer URL to B.
	patchBody := `{"issuer_url":"https://idp-b.example.com","client_secret":"secret-b"}`
	patchResp := doPatchSSO(t, ctx, ts, token, reg.OrgID, patchBody)
	defer patchResp.Body.Close() //nolint:errcheck,gosec
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("patch: got %d, want 200", patchResp.StatusCode)
	}

	// Old issuer should be evicted from cache.
	if _, cached := srv.oidcProviders.get("https://idp-a.example.com"); cached {
		t.Error("old issuer URL still in OIDC provider cache after PATCH — should be evicted")
	}
}

func TestDeleteSSO_EvictsOIDCProviderCache(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-devict@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-devict@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Create SSO connection.
	body := `{"display_name":"Del IdP","issuer_url":"https://idp-del.example.com","client_id":"test","client_secret":"secret","enabled":false}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, body)
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", resp.StatusCode)
	}

	// Simulate a cached OIDC provider.
	srv.oidcProviders.add("https://idp-del.example.com", &oidc.Provider{})

	// Delete the connection.
	delResp := doDeleteSSO(t, ctx, ts, token, reg.OrgID)
	defer delResp.Body.Close() //nolint:errcheck,gosec
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: got %d, want 204", delResp.StatusCode)
	}

	// Issuer should be evicted from cache.
	if _, cached := srv.oidcProviders.get("https://idp-del.example.com"); cached {
		t.Error("issuer URL still in OIDC provider cache after DELETE — should be evicted")
	}
}

// ── Contract tests ──────────────────────────────────────────────────────────

func TestCreateSSO_MalformedJSON(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-malform@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-malform@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, "{bad")
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
}

func TestCreateSSO_ValidationErrorFormat(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-valfmt@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-valfmt@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Missing display_name should return 422 with problem+json and field location.
	body := `{"issuer_url":"https://x","client_id":"c","client_secret":"s"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("got %d, want 422", resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	errors, ok := problem["errors"].([]any)
	if !ok || len(errors) == 0 {
		t.Fatalf("expected errors array, got %v", problem["errors"])
	}
	firstErr, _ := errors[0].(map[string]any)
	if loc, _ := firstErr["location"].(string); loc != "body.display_name" {
		t.Errorf("error location = %q, want body.display_name", loc)
	}
}

// ── Audit integration ───────────────────────────────────────────────────────

func newAuditSSOServer(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server, *audit.Writer) {
	t.Helper()
	srv, ts := newSSOServer(t, db)
	w := audit.NewWriter(db.Store, slog.Default())
	srv.auditWriter = w
	return srv, ts, w
}

// ── Config holder integration ────────────────────────────────────────────────

func TestSSOEncryptionKey_ReadsFromConfigHolder(t *testing.T) {
	t.Parallel()

	// The holder has a different key than srv.cfg.
	holderKey := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	startupKey := [32]byte{99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
		99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99}

	holder := config.NewHolder(&config.ReloadableConfig{
		SSOEncryptionKey: holderKey,
	})
	cfg := &config.Config{ //nolint:exhaustruct // test: only SSO key needed
		SSOEncryptionKey: hex.EncodeToString(startupKey[:]),
	}
	srv, _ := NewServer(nil, cfg, ServerDeps{ConfigHolder: holder})
	t.Cleanup(srv.Close)

	got, err := srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	if got != holderKey {
		t.Errorf("ssoEncryptionKey returned startup key, want holder key")
	}
}

func TestSSOEncryptionKey_FallsBackToStartupConfig(t *testing.T) {
	t.Parallel()

	startupKey := [32]byte{42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
		42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42}

	// No config holder — should fall back to startup config.
	cfg := &config.Config{ //nolint:exhaustruct // test: only SSO key needed
		SSOEncryptionKey: hex.EncodeToString(startupKey[:]),
	}
	srv, _ := NewServer(nil, cfg, ServerDeps{})
	t.Cleanup(srv.Close)

	got, err := srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	if got != startupKey {
		t.Errorf("ssoEncryptionKey should fall back to startup config when no holder")
	}
}

// TestSSOEncryptionKey_StartupKeyRefusals covers the startup fallback, which
// decodes with config.DecodeEncryptionKey: an invalid key and the all-zero key,
// which the code reads as "no key", are errors, and the error is the decoder's,
// which holds no character of the key (tested in internal/config).
func TestSSOEncryptionKey_StartupKeyRefusals(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{
		"~" + strings.Repeat("a", 63): "SSO_ENCRYPTION_KEY: the character at index 0 (counting from 0) is not a hex digit",
		strings.Repeat("0", 64):       "SSO_ENCRYPTION_KEY is all zeros, which means no key",
	} {
		cfg := &config.Config{ //nolint:exhaustruct // test: only SSO key needed
			SSOEncryptionKey: key,
		}
		srv, _ := NewServer(nil, cfg, ServerDeps{})
		t.Cleanup(srv.Close)

		got, err := srv.ssoEncryptionKey()
		if err == nil || err.Error() != want {
			t.Errorf("ssoEncryptionKey error = %v, want %q", err, want)
		}
		if got != ([32]byte{}) {
			t.Errorf("ssoEncryptionKey = %x with an error, want zero", got)
		}
	}
}

func TestSSOEncryptionKey_FallsBackWhenHolderHasZeroKey(t *testing.T) {
	t.Parallel()

	startupKey := [32]byte{42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
		42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42}

	// Holder has zero-value SSO key — should fall back to startup config.
	holder := config.NewHolder(&config.ReloadableConfig{})
	cfg := &config.Config{ //nolint:exhaustruct // test: only SSO key needed
		SSOEncryptionKey: hex.EncodeToString(startupKey[:]),
	}
	srv, _ := NewServer(nil, cfg, ServerDeps{ConfigHolder: holder})
	t.Cleanup(srv.Close)

	got, err := srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	if got != startupKey {
		t.Errorf("ssoEncryptionKey should fall back to startup config when holder has zero key")
	}
}

func TestSSOEncryptionKeyPrevious_ReadsFromConfigHolder(t *testing.T) {
	t.Parallel()

	holderPrevKey := [32]byte{10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160,
		170, 180, 190, 200, 210, 220, 230, 240, 250, 1, 2, 3, 4, 5, 6, 7}
	startupPrevKey := [32]byte{88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88,
		88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88, 88}

	holder := config.NewHolder(&config.ReloadableConfig{
		SSOEncryptionKeyPrev: holderPrevKey,
	})
	cfg := &config.Config{ //nolint:exhaustruct // test: only SSO prev key needed
		SSOEncryptionKeyPrevious: hex.EncodeToString(startupPrevKey[:]),
	}
	srv, _ := NewServer(nil, cfg, ServerDeps{ConfigHolder: holder})
	t.Cleanup(srv.Close)

	got := srv.ssoEncryptionKeyPrevious()
	if got != holderPrevKey {
		t.Errorf("ssoEncryptionKeyPrevious returned startup key, want holder key")
	}
}

func TestSSOEncryptionKeyPrevious_FallsBackToStartupConfig(t *testing.T) {
	t.Parallel()

	startupPrevKey := [32]byte{77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77,
		77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77}

	// No config holder — should fall back to startup config.
	cfg := &config.Config{ //nolint:exhaustruct // test: only SSO prev key needed
		SSOEncryptionKeyPrevious: hex.EncodeToString(startupPrevKey[:]),
	}
	srv, _ := NewServer(nil, cfg, ServerDeps{})
	t.Cleanup(srv.Close)

	got := srv.ssoEncryptionKeyPrevious()
	if got != startupPrevKey {
		t.Errorf("ssoEncryptionKeyPrevious should fall back to startup config when no holder")
	}
}

func TestAudit_SSOOperations(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, aw := newAuditSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "audit-sso@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "audit-sso@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")
	orgID := mustParseUUID(t, reg.OrgID)

	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Sub-tests run sequentially: create → update → delete.
	t.Run("Create", func(t *testing.T) {
		body := `{"display_name":"Audit IdP","issuer_url":"https://idp.example.com","client_id":"test","client_secret":"secret","enabled":false}`
		resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, body)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create: got %d, want 201", resp.StatusCode)
		}

		aw.Flush()

		entry := findAuditEntry(t, db, orgID, "sso_connection", "create")
		if entry == nil {
			t.Fatal("no audit entry for SSO create")
		}
		if !entry.Success {
			t.Error("expected success=true")
		}

		// Verify client_secret is pre-redacted in new_state (defense-in-depth).
		if entry.NewState != nil {
			var state map[string]any
			if err := json.Unmarshal(entry.NewState, &state); err != nil {
				t.Fatalf("unmarshal new_state: %v", err)
			}
			if v, ok := state["client_secret"]; ok {
				if v != "[REDACTED]" {
					t.Errorf("client_secret in audit new_state: got %v, want [REDACTED]", v)
				}
			}
		}
	})

	t.Run("Update", func(t *testing.T) {
		body := `{"display_name":"Updated IdP"}`
		resp := doPatchSSO(t, ctx, ts, token, reg.OrgID, body)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("patch: got %d, want 200", resp.StatusCode)
		}

		aw.Flush()

		entry := findAuditEntry(t, db, orgID, "sso_connection", "update")
		if entry == nil {
			t.Fatal("no audit entry for SSO update")
		}
		if !entry.Success {
			t.Error("expected success=true")
		}
	})

	t.Run("Delete", func(t *testing.T) {
		conn, err := db.GetSSOConnection(ctx, orgID)
		if err != nil || conn == nil {
			t.Fatalf("GetSSOConnection = %v (%v)", conn, err)
		}
		owner := mustParseUUID(t, reg.UserID)
		if err := db.LinkSSOIdentity(ctx, conn.ID, conn.IssuerUrl, owner, "subject", "audit@example.com"); err != nil {
			t.Fatalf("LinkSSOIdentity: %v", err)
		}
		resp := doDeleteSSO(t, ctx, ts, token, reg.OrgID)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("delete: got %d, want 204", resp.StatusCode)
		}

		aw.Flush()

		entry := findAuditEntry(t, db, orgID, "sso_connection", "delete")
		if entry == nil {
			t.Fatal("no audit entry for SSO delete")
		}
		if got := string(entry.NewState); !strings.Contains(strings.ReplaceAll(got, " ", ""), `"identity_links_removed":1`) {
			t.Errorf("new state = %s, want one link removed", got)
		}
		if !entry.Success {
			t.Error("expected success=true")
		}
	})
}

// TestSSODelete_BlockedBySCIM verifies that DELETE SSO returns 409 when a SCIM config
// is linked to the SSO connection.
func TestSSODelete_BlockedBySCIM(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-scim@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-scim@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)

	// Set enterprise tier.
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Create SSO connection.
	createBody := `{"display_name":"SCIM IdP","issuer_url":"https://idp.scim.com","client_id":"scim-client","client_secret":"scim-secret"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create SSO: got %d, want 201. Body: %s", resp.StatusCode, body)
	}

	// Get SSO connection ID from the response.
	var created map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	ssoConnID := mustParseUUID(t, created["id"].(string))

	// Create a SCIM config linked to this SSO connection.
	_, err := db.CreateSCIMConfig(ctx, orgID, ssoConnID, true, "tokenhash123", "tok_", "viewer")
	if err != nil {
		t.Fatalf("create scim config: %v", err)
	}

	// DELETE SSO — should be blocked with 409.
	resp2 := doDeleteSSO(t, ctx, ts, token, reg.OrgID)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(resp2.Body)
		t.Errorf("delete SSO with SCIM: got %d, want 409. Body: %s", resp2.StatusCode, body)
	}
}

// TestSSODelete_NoSCIM_StillWorks verifies that DELETE SSO still returns 204
// when no SCIM config exists.
func TestSSODelete_NoSCIM_StillWorks(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)

	reg := doRegister(t, ctx, ts, "sso-noscim@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "sso-noscim@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID := mustParseUUID(t, reg.OrgID)

	// Set enterprise tier.
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(orgID)

	// Create SSO connection (no SCIM config).
	createBody := `{"display_name":"Plain IdP","issuer_url":"https://idp.plain.com","client_id":"plain-client","client_secret":"plain-secret"}`
	resp := doCreateSSO(t, ctx, ts, token, reg.OrgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create SSO: got %d, want 201. Body: %s", resp.StatusCode, body)
	}

	// DELETE SSO — should succeed with 204.
	resp2 := doDeleteSSO(t, ctx, ts, token, reg.OrgID)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("delete SSO without SCIM: got %d, want 204. Body: %s", resp2.StatusCode, body)
	}
}

// TestPatchSSO_StoredSecretStaysWithItsIssuer verifies that the stored client secret is
// sent to no host but the one it was saved for: an issuer at another scheme, host or port
// needs a client_secret in the same request. A blank client_secret is refused, not stored.
func TestPatchSSO_StoredSecretStaysWithItsIssuer(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	ctx := context.Background()
	orgID := mustParseUUID(t, o.orgID)
	o.must(t, http.MethodPost, "/sso",
		`{"display_name":"IdP","issuer_url":"https://idp.example.com/a","client_id":"c","client_secret":"first-secret"}`, http.StatusCreated)

	for _, tc := range []struct {
		label, body string
		wantStatus  int
	}{
		{"empty secret", `{"client_secret":""}`, http.StatusUnprocessableEntity},
		{"blank secret", `{"client_secret":"  "}`, http.StatusUnprocessableEntity},
		{"another host", `{"issuer_url":"https://idp.example.net/a"}`, http.StatusUnprocessableEntity},
		{"another host with a blank secret", `{"issuer_url":"https://idp.example.net/a","client_secret":" "}`, http.StatusUnprocessableEntity},
		{"the same host in capitals", `{"issuer_url":"https://IDP.example.com/a"}`, http.StatusOK},
		{"another path", `{"issuer_url":"https://idp.example.com/b"}`, http.StatusOK},
		{"the default port written out", `{"issuer_url":"https://idp.example.com:443/b"}`, http.StatusOK},
		{"the port of the other scheme", `{"issuer_url":"https://idp.example.com:80/b"}`, http.StatusUnprocessableEntity},
		{"the default port left out", `{"issuer_url":"https://idp.example.com/b"}`, http.StatusOK},
		{"another host with a secret", `{"issuer_url":"https://idp.example.net/a","client_secret":"second-secret"}`, http.StatusOK},
	} {
		t.Run(tc.label, func(t *testing.T) {
			before, err := o.db.GetSSOConnection(ctx, orgID)
			if err != nil {
				t.Fatalf("GetSSOConnection: %v", err)
			}
			raw := o.must(t, http.MethodPatch, "/sso", tc.body, tc.wantStatus)
			after, err := o.db.GetSSOConnection(ctx, orgID)
			if err != nil {
				t.Fatalf("GetSSOConnection: %v", err)
			}
			if tc.wantStatus == http.StatusOK {
				return
			}
			if got := problemLocations(t, raw); !slices.Equal(got, []string{"body.client_secret"}) {
				t.Errorf("error locations = %v, want [body.client_secret]", got)
			}
			if after.IssuerUrl != before.IssuerUrl || !bytes.Equal(after.ClientSecretEnc, before.ClientSecretEnc) {
				t.Errorf("a refused patch changed the connection: issuer %q to %q", before.IssuerUrl, after.IssuerUrl)
			}
		})
	}
}

// TestSSODomains_SameDomainTwice verifies that entries that name one domain, differing only
// in letter case or surrounding spaces, are one domain: it is stored and answered once, in
// the place of its first entry.
func TestSSODomains_SameDomainTwice(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)
	token, orgID := setupSSOWithDomains(t, db, srv, ts, "sso-twice@example.com", nil, false)

	resp := doPutSSODomains(t, ctx, ts, token, orgID, `{"domains":["b.example.com","a.example.com"," B.Example.com ","a.example.com"]}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT domains = %d (%v), want 200. Body: %s", resp.StatusCode, err, body)
	}
	var answer ssoDomainsResponse
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("decode answer: %v", err)
	}
	want := []string{"a.example.com", "b.example.com"}
	var answered []string
	for _, d := range answer.Domains {
		answered = append(answered, d.Domain)
	}
	if !slices.Equal(answered, want) {
		t.Errorf("domains in the answer = %v, want %v", answered, want)
	}
	orgUUID := mustParseUUID(t, orgID)
	conn, err := db.GetSSOConnection(ctx, orgUUID)
	if err != nil || conn == nil {
		t.Fatalf("GetSSOConnection = (%v, %v)", conn, err)
	}
	stored, err := db.ListSSOEmailDomains(ctx, orgUUID, conn.ID)
	if err != nil {
		t.Fatalf("ListSSOEmailDomains: %v", err)
	}
	var names []string
	for _, d := range stored {
		names = append(names, d.Domain)
	}
	if !slices.Equal(names, want) {
		t.Errorf("stored domains = %v, want %v", names, want)
	}
}
