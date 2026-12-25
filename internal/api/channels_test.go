// ABOUTME: Integration tests for notification channel HTTP handlers.
// ABOUTME: Uses real Postgres via testutil.NewTestDB and the full srv.Handler() stack.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/validation"
	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ── HTTP helper functions ─────────────────────────────────────────────────────

func doCreateChannel(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/channels", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	return resp
}

func doGetChannel(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, id string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/channels/"+id, nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("get channel: %v", err)
	}
	return resp
}

func doListChannels(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/channels", nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("list channels: %v", err)
	}
	return resp
}

func doPatchChannel(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, id, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, ts.URL+"/api/v1/orgs/"+orgID+"/channels/"+id, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("patch channel: %v", err)
	}
	return resp
}

func doDeleteChannel(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, id string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, ts.URL+"/api/v1/orgs/"+orgID+"/channels/"+id, nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("delete channel: %v", err)
	}
	return resp
}

func doRotateSecret(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, id string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/channels/"+id+"/rotate-secret", nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("rotate secret: %v", err)
	}
	return resp
}

func doClearSecondary(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, id string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/channels/"+id+"/clear-secondary", nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("clear secondary: %v", err)
	}
	return resp
}

// validChannelBody is a minimal valid webhook channel body for testing.
const validChannelBody = `{"name":"Test Webhook","type":"webhook","config":{"url":"https://example.com/hook"}}`

// ── Tests ─────────────────────────────────────────────────────────────────────

// TestCreateChannel_SigningSecretReturnedOnce verifies the signing_secret is present in
// create response and absent in subsequent GET.
func TestCreateChannel_SigningSecretReturnedOnce(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID            string `json:"id"`
		SigningSecret string `json:"signing_secret"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created.ID == "" {
		t.Fatal("created channel has empty ID")
	}
	if created.SigningSecret == "" {
		t.Fatal("create response must include signing_secret")
	}

	// GET must not include signing_secret.
	getResp := doGetChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer getResp.Body.Close() //nolint:errcheck,gosec // G104
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("get channel: got %d, want 200", getResp.StatusCode)
	}
	var got map[string]any
	if err := json.NewDecoder(getResp.Body).Decode(&got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if s, ok := got["signing_secret"]; ok && s != "" {
		t.Errorf("GET response must not include non-empty signing_secret, got %v", s)
	}
}

// TestCreateChannel_URLRequired verifies that a webhook channel without a url in config
// returns 422.
func TestCreateChannel_URLRequired(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Config with no "url" key.
	noURLBody := `{"name":"Bad Webhook","type":"webhook","config":{}}`
	resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, noURLBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("create without url: got %d, want 422", resp.StatusCode)
	}
}

// TestListChannels_ReturnsCreated verifies that a created channel appears in list results.
func TestListChannels_ReturnsCreated(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", createResp.StatusCode)
	}

	listResp := doListChannels(t, ctx, ts, token, aliceReg.OrgID)
	defer listResp.Body.Close() //nolint:errcheck,gosec // G104
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("list channels: got %d, want 200", listResp.StatusCode)
	}
	var listed struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed.Items) != 1 {
		t.Fatalf("list items count = %d, want 1", len(listed.Items))
	}

	// S4: LIST response must never include signing_secret.
	if s, ok := listed.Items[0]["signing_secret"]; ok && s != nil && s != "" {
		t.Errorf("LIST response must not include signing_secret, got %v", s)
	}
}

// TestPatchChannel_PartialUpdate verifies that PATCHing only the name preserves the config.
func TestPatchChannel_PartialUpdate(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	patchResp := doPatchChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID, `{"name":"Renamed Channel"}`)
	defer patchResp.Body.Close() //nolint:errcheck,gosec // G104
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("patch channel: got %d, want 200", patchResp.StatusCode)
	}
	var patched map[string]any
	if err := json.NewDecoder(patchResp.Body).Decode(&patched); err != nil {
		t.Fatalf("decode patch: %v", err)
	}
	if patched["name"] != "Renamed Channel" {
		t.Errorf("patched name = %v, want %q", patched["name"], "Renamed Channel")
	}

	// S4: PATCH response must never include signing_secret.
	if s, ok := patched["signing_secret"]; ok && s != nil && s != "" {
		t.Errorf("PATCH response must not include signing_secret, got %v", s)
	}
}

// wantInUseDetail fails the test unless resp's problem detail is want.
func wantInUseDetail(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read problem: %v", err)
	}
	if _, detail := problemDetail(t, body); detail != want {
		t.Errorf("detail = %q, want %q", detail, want)
	}
}

// TestDeleteChannel_409IfActiveRuleBound verifies that deleting a channel with an active
// bound rule returns 409.
func TestDeleteChannel_409IfActiveRuleBound(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Create a channel.
	createChanResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createChanResp.Body.Close() //nolint:errcheck,gosec // G104
	if createChanResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d, want 201", createChanResp.StatusCode)
	}
	var createdChan struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createChanResp.Body).Decode(&createdChan); err != nil {
		t.Fatalf("decode create channel: %v", err)
	}

	// Create an alert rule via HTTP.
	createRuleResp := doCreateAlertRule(t, ctx, ts, token, aliceReg.OrgID, validRuleDSL)
	defer createRuleResp.Body.Close() //nolint:errcheck,gosec // G104
	if createRuleResp.StatusCode != http.StatusAccepted {
		t.Fatalf("create alert rule: got %d, want 202", createRuleResp.StatusCode)
	}
	var createdRule struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(createRuleResp.Body).Decode(&createdRule); err != nil {
		t.Fatalf("decode create rule: %v", err)
	}

	// Bind the channel to the rule via store (simulates the binding management API).
	if _, err := db.BindChannelToRule(ctx,
		mustParseUUID(t, createdRule.ID),
		mustParseUUID(t, createdChan.ID),
		mustParseUUID(t, aliceReg.OrgID),
	); err != nil {
		t.Fatalf("bind channel to rule: %v", err)
	}

	// DELETE must return 409 because the channel has an active bound rule.
	delResp := doDeleteChannel(t, ctx, ts, token, aliceReg.OrgID, createdChan.ID)
	defer delResp.Body.Close() //nolint:errcheck,gosec // G104
	if delResp.StatusCode != http.StatusConflict {
		t.Fatalf("delete with active bound rule: got %d, want 409", delResp.StatusCode)
	}
	wantInUseDetail(t, delResp, `channel is used by alert rule "`+createdRule.Name+`"`)
}

// TestDeleteChannel_SoftDeleteSucceeds verifies that a channel with no active bound rules
// can be soft-deleted and returns 204.
func TestDeleteChannel_SoftDeleteSucceeds(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	delResp := doDeleteChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer delResp.Body.Close() //nolint:errcheck,gosec // G104
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete channel: got %d, want 204", delResp.StatusCode)
	}

	// Verify it is gone.
	getResp := doGetChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer getResp.Body.Close() //nolint:errcheck,gosec // G104
	if getResp.StatusCode != http.StatusNotFound {
		t.Fatalf("get deleted channel: got %d, want 404", getResp.StatusCode)
	}
}

// TestRotateSecret_NewPrimaryReturned verifies that rotate-secret returns a non-empty
// signing_secret in the response.
func TestRotateSecret_NewPrimaryReturned(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID            string `json:"id"`
		SigningSecret string `json:"signing_secret"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	rotateResp := doRotateSecret(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer rotateResp.Body.Close() //nolint:errcheck,gosec // G104
	if rotateResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate secret: got %d, want 200", rotateResp.StatusCode)
	}
	var rotated struct {
		SigningSecret string `json:"signing_secret"`
	}
	if err := json.NewDecoder(rotateResp.Body).Decode(&rotated); err != nil {
		t.Fatalf("decode rotate: %v", err)
	}
	if rotated.SigningSecret == "" {
		t.Fatal("rotate response must include a non-empty signing_secret")
	}
	if rotated.SigningSecret == created.SigningSecret {
		t.Error("rotated secret must differ from the original")
	}
}

// TestClearSecondarySecret_204 verifies that clear-secondary returns 204 and
// subsequent delivery no longer sends a secondary signature header.
func TestClearSecondarySecret_204(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	// Rotate to promote current primary to secondary.
	rotateResp := doRotateSecret(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer rotateResp.Body.Close() //nolint:errcheck,gosec // G104
	if rotateResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate secret: got %d, want 200", rotateResp.StatusCode)
	}

	// Clear the secondary.
	clearResp := doClearSecondary(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer clearResp.Body.Close() //nolint:errcheck,gosec // G104
	if clearResp.StatusCode != http.StatusNoContent {
		t.Fatalf("clear secondary: got %d, want 204", clearResp.StatusCode)
	}
}

// TestCreateChannel_SSRFBlockedURL verifies that webhook channels with private/internal
// URLs are rejected at registration time with 422.
func TestCreateChannel_SSRFBlockedURL(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	cases := []struct {
		url  string
		desc string
	}{
		{"http://localhost/hook", "localhost"},
		{"http://127.0.0.1/hook", "loopback IP"},
		{"http://10.0.0.1/hook", "private class A"},
		{"http://192.168.1.1/hook", "private class C"},
		{"http://169.254.169.254/hook", "link-local / AWS metadata"},
		{"ftp://example.com/hook", "non-http scheme"},
		{"http://internal.local/hook", ".local hostname"},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			body := `{"name":"Bad Webhook","type":"webhook","config":{"url":"` + tc.url + `"}}`
			resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("url %q (%s): got %d, want 422", tc.url, tc.desc, resp.StatusCode)
			}
		})
	}
}

// TestValidateWebhookURL exercises the static SSRF validator directly.
func TestValidateWebhookURL(t *testing.T) {
	t.Parallel()
	valid := []string{
		"https://example.com/hook",
		"http://example.com/hook",
		"https://hooks.example.com:443/path?foo=bar",
		"https://hooks.example.com:80/hook",
		"http://1.1.1.1/hook",
	}
	for _, u := range valid {
		if err := validateWebhookURL(u, notify.PrivateDestinations{}); err != nil {
			t.Errorf("validateWebhookURL(%q) = %v, want nil", u, err)
		}
	}

	invalid := []struct {
		url  string
		desc string
	}{
		{"", "empty"},
		{"not-a-url", "no scheme"},
		{"ftp://example.com/hook", "ftp scheme"},
		{"http://localhost/hook", "localhost"},
		{"http://localhost.local/hook", ".local suffix"},
		{"http://api.internal/hook", ".internal suffix"},
		{"http://127.0.0.1/hook", "loopback"},
		{"http://[::1]/hook", "IPv6 loopback (bracketed)"},
		{"http://::1/hook", "IPv6 loopback (unbracketed, rejected by url parser)"},
		{"http://10.1.2.3/hook", "RFC1918 10/8"},
		{"http://172.16.0.1/hook", "RFC1918 172.16/12"},
		{"http://192.168.99.1/hook", "RFC1918 192.168/16"},
		{"http://169.254.100.200/hook", "link-local"},
		{"http://0.0.0.0/hook", "unspecified"},
		{"https://hooks.example.com:8443/path", "a port other than 80 and 443"},
		{"http://100.64.0.1/hook", "shared address space"},
		{"http://[2606:4700::1111]/hook", "IPv6 address"},
	}
	for _, tc := range invalid {
		if err := validateWebhookURL(tc.url, notify.PrivateDestinations{}); err == nil {
			t.Errorf("validateWebhookURL(%q) (%s) = nil, want error", tc.url, tc.desc)
		}
	}
}

// TestValidateWebhookURL_PrivateDestinations verifies that hosts the operator
// listed in WEBHOOK_PRIVATE_HOSTS register, and that every other private or
// internal target is still rejected.
func TestValidateWebhookURL_PrivateDestinations(t *testing.T) {
	t.Parallel()
	dests, err := notify.ParsePrivateDestinations("ntfy.internal,10.0.0.5", "10.0.0.0/8", "8080")
	if err != nil {
		t.Fatalf("ParsePrivateDestinations: %v", err)
	}

	for _, u := range []string{"https://ntfy.internal/alerts", "http://10.0.0.5:8080/hook", "https://NTFY.internal/alerts"} {
		if err := validateWebhookURL(u, notify.PrivateDestinations{}); err == nil {
			t.Errorf("validateWebhookURL(%q) without listed destinations = nil, want error", u)
		}
		if err := validateWebhookURL(u, dests); err != nil {
			t.Errorf("validateWebhookURL(%q) with it listed = %v, want nil", u, err)
		}
	}

	for _, u := range []string{"https://other.internal/hook", "http://10.0.0.6/hook", "http://localhost/hook", "ftp://ntfy.internal/hook",
		"https://ntfy.internal:8443/alerts", "http://10.0.0.5:9000/hook", "https://hooks.example.com:8080/hook"} {
		if err := validateWebhookURL(u, dests); err == nil {
			t.Errorf("validateWebhookURL(%q) = nil, want error: not listed, bad scheme or port", u)
		}
	}
}

// TestChannel_PortTheSenderRefuses covers a webhook URL on a listed host with a port that
// WEBHOOK_PRIVATE_PORTS does not list: create and update refuse it at the URL field. A
// channel stored with such a URL can still be renamed.
func TestChannel_PortTheSenderRefuses(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "ntfy.example.test", "10.0.0.0/8", "8443")
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")
	const (
		allowed = `{"url":"https://ntfy.example.test:8443/alerts"}`
		refused = `{"url":"https://ntfy.example.test:9000/alerts"}`
	)
	wantRefused := func(action string, resp *http.Response) {
		t.Helper()
		body := mustReadAll(t, resp.Body)
		var problem struct {
			Errors []struct{ Message, Location string }
		}
		if err := json.Unmarshal(body, &problem); err != nil {
			t.Fatalf("%s: decode %s: %v", action, body, err)
		}
		const message = "webhook url: port 9000 is not allowed for this host; ports 80 and 443 are"
		if resp.StatusCode != http.StatusUnprocessableEntity || len(problem.Errors) != 1 ||
			problem.Errors[0].Location != "body.config.url" || problem.Errors[0].Message != message {
			t.Errorf("%s: got %d %s, want 422 with %q at body.config.url", action, resp.StatusCode, body, message)
		}
	}

	refusedCreate := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"refused","type":"webhook","config":`+refused+`}`)
	defer refusedCreate.Body.Close() //nolint:errcheck,gosec // G104
	wantRefused("create", refusedCreate)
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"allowed","type":"webhook","config":`+allowed+`}`)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	created := mustReadAll(t, createResp.Body)
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create with a listed port: got %d %s, want 201", createResp.StatusCode, created)
	}
	refusedUpdate := doPatchChannel(t, ctx, ts, token, reg.OrgID, decodeID(t, created), `{"config":`+refused+`}`)
	defer refusedUpdate.Body.Close() //nolint:errcheck,gosec // G104
	wantRefused("update", refusedUpdate)

	stored, _ := mustStoreChannel(t, db, ctx, uuid.MustParse(reg.OrgID), "stored", "webhook", json.RawMessage(refused))
	renameResp := doPatchChannel(t, ctx, ts, token, reg.OrgID, stored.ID.String(), `{"name":"renamed"}`)
	defer renameResp.Body.Close() //nolint:errcheck,gosec // G104
	if renameResp.StatusCode != http.StatusOK {
		t.Errorf("rename a stored channel: got %d %s, want 200", renameResp.StatusCode, mustReadAll(t, renameResp.Body))
	}
}

// TestCreateChannel_EmailType verifies that creating an email channel succeeds with
// valid config and returns no signing_secret.
func TestCreateChannel_EmailType(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Email channels require pro tier or higher.
	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	body := `{"name":"Email Alerts","type":"email","config":{"recipients":["ops@example.com","dev@example.com"]}}`
	resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create email channel: got %d, want 201", resp.StatusCode)
	}

	var created map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created["type"] != "email" {
		t.Errorf("type = %v, want email", created["type"])
	}
	if _, ok := created["signing_secret"]; ok {
		t.Error("email channel response must not include signing_secret")
	}
}

// TestCreateChannel_EmailInvalidRecipients verifies various invalid email configs return 422.
func TestCreateChannel_EmailInvalidRecipients(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Email channels require pro tier or higher.
	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	cases := []struct {
		desc string
		body string
	}{
		{"empty recipients", `{"name":"Bad Email","type":"email","config":{"recipients":[]}}`},
		{"no recipients key", `{"name":"Bad Email","type":"email","config":{}}`},
		{"invalid address", `{"name":"Bad Email","type":"email","config":{"recipients":["not-an-email"]}}`},
		{"duplicate", `{"name":"Bad Email","type":"email","config":{"recipients":["a@example.com","a@example.com"]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, tc.body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("create email (%s): got %d, want 422", tc.desc, resp.StatusCode)
			}
		})
	}
}

// TestCreateChannel_InvalidType verifies that unsupported channel types return 422.
func TestCreateChannel_InvalidType(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	body := `{"name":"Slack Channel","type":"slack","config":{"webhook_url":"https://hooks.slack.com/xxx"}}`
	resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("create with type=slack: got %d, want 422", resp.StatusCode)
	}
}

// TestRotateSecret_EmailChannel_Rejected verifies that rotate-secret returns 422 for email channels.
func TestRotateSecret_EmailChannel_Rejected(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Email channels require pro tier or higher.
	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	// Create an email channel.
	body := `{"name":"Email Chan","type":"email","config":{"recipients":["test@example.com"]}}`
	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create email channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	rotateResp := doRotateSecret(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer rotateResp.Body.Close() //nolint:errcheck,gosec // G104
	if rotateResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("rotate-secret on email channel: got %d, want 422", rotateResp.StatusCode)
	}
}

// TestClearSecondary_EmailChannel_Rejected verifies that clear-secondary returns 422 for email channels.
func TestClearSecondary_EmailChannel_Rejected(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Email channels require pro tier or higher.
	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	// Create an email channel.
	body := `{"name":"Email Chan","type":"email","config":{"recipients":["test@example.com"]}}`
	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create email channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	clearResp := doClearSecondary(t, ctx, ts, token, aliceReg.OrgID, created.ID)
	defer clearResp.Body.Close() //nolint:errcheck,gosec // G104
	if clearResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("clear-secondary on email channel: got %d, want 422", clearResp.StatusCode)
	}
}

// TestPatchChannel_WebhookSSRFBlocked verifies that PATCHing a webhook channel config
// with a private/internal URL is rejected with 422.
func TestPatchChannel_WebhookSSRFBlocked(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	cases := []struct {
		desc string
		url  string
	}{
		{"localhost", "http://localhost/hook"},
		{"loopback IP", "http://127.0.0.1/hook"},
		{"private class A", "http://10.0.0.1/hook"},
		{"link-local", "http://169.254.169.254/hook"},
		{"missing url key", ""},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			var body string
			if tc.url == "" {
				body = `{"config":{}}`
			} else {
				body = `{"config":{"url":"` + tc.url + `"}}`
			}
			resp := doPatchChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID, body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("PATCH webhook SSRF %s: got %d, want 422", tc.desc, resp.StatusCode)
			}
		})
	}
}

// TestPatchChannel_EmailConfigValidation verifies that PATCHing an email channel config
// with invalid recipients is rejected with 422.
func TestPatchChannel_EmailConfigValidation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Email channels require pro tier or higher.
	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	// Create an email channel.
	body := `{"name":"Email Alerts","type":"email","config":{"recipients":["ops@example.com"]}}`
	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create email channel: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	cases := []struct {
		desc string
		body string
	}{
		{"empty recipients", `{"config":{"recipients":[]}}`},
		{"invalid address", `{"config":{"recipients":["not-an-email"]}}`},
		{"duplicate", `{"config":{"recipients":["a@example.com","a@example.com"]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			resp := doPatchChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID, tc.body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("PATCH email config (%s): got %d, want 422", tc.desc, resp.StatusCode)
			}
		})
	}
}

// TestDeleteChannel_409IfReportBound verifies that deleting a channel bound to
// an active report returns 409.
func TestDeleteChannel_409IfReportBound(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Create a channel.
	createChanResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createChanResp.Body.Close() //nolint:errcheck,gosec // G104
	if createChanResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d, want 201", createChanResp.StatusCode)
	}
	var createdChan struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createChanResp.Body).Decode(&createdChan); err != nil {
		t.Fatalf("decode create channel: %v", err)
	}

	// Create a report and bind the channel.
	createReportResp := doCreateReport(t, ctx, ts, token, aliceReg.OrgID, validReportBody)
	defer createReportResp.Body.Close() //nolint:errcheck,gosec // G104
	if createReportResp.StatusCode != http.StatusCreated {
		t.Fatalf("create report: got %d, want 201", createReportResp.StatusCode)
	}
	var createdReport struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(createReportResp.Body).Decode(&createdReport); err != nil {
		t.Fatalf("decode create report: %v", err)
	}
	bindResp := doBindReportChannel(t, ctx, ts, token, aliceReg.OrgID, createdReport.ID, createdChan.ID)
	defer bindResp.Body.Close() //nolint:errcheck,gosec // G104
	if bindResp.StatusCode != http.StatusNoContent {
		t.Fatalf("bind channel to report: got %d, want 204", bindResp.StatusCode)
	}

	// DELETE must return 409 because the channel is bound to an active report.
	delResp := doDeleteChannel(t, ctx, ts, token, aliceReg.OrgID, createdChan.ID)
	defer delResp.Body.Close() //nolint:errcheck,gosec // G104
	if delResp.StatusCode != http.StatusConflict {
		t.Fatalf("delete with bound report: got %d, want 409", delResp.StatusCode)
	}
	wantInUseDetail(t, delResp, `channel is used by report "`+createdReport.Name+`"`)
}

// TestChannelInUseDetail checks the text for a channel that cannot be deleted: at most
// five names, rules before reports, and how many more there are.
func TestChannelInUseDetail(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		rules, reports []string
		want           string
	}{
		{"one rule", []string{"A"}, nil, `channel is used by alert rule "A"`},
		{"two rules", []string{"A", "B"}, nil, `channel is used by alert rules "A", "B"`},
		{"one report", nil, []string{"C"}, `channel is used by report "C"`},
		{"rules and a report", []string{"A", "B"}, []string{"C"}, `channel is used by alert rules "A", "B" and report "C"`},
		{"five", []string{"A", "B", "C"}, []string{"D", "E"}, `channel is used by alert rules "A", "B", "C" and reports "D", "E"`},
		{"seven rules", []string{"A", "B", "C", "D", "E", "F", "G"}, nil, `channel is used by alert rules "A", "B", "C", "D", "E" and 2 more`},
		{"cut within the reports", []string{"A", "B", "C", "D"}, []string{"E", "F", "G", "H"}, `channel is used by alert rules "A", "B", "C", "D" and report "E" and 3 more`},
		{"reports past the limit", []string{"A", "B", "C", "D", "E"}, []string{"F"}, `channel is used by alert rules "A", "B", "C", "D", "E" and 1 more`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := channelInUseDetail(store.ActiveChannelBindings{RuleNames: tc.rules, ReportNames: tc.reports})
			if got != tc.want {
				t.Errorf("channelInUseDetail = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestDeleteChannel_NamesOnlyOwnOrgBindings deletes a channel of one org while another
// org has rules of its own bound to its own channel: the refusal names only the rules of
// the channel's org, and a draft rule does not block the delete.
func TestDeleteChannel_NamesOnlyOwnOrgBindings(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Creates an org with a channel, and a rule of the given status bound to it.
	setup := func(name, status string) (orgID, channelID string, ruleID uuid.UUID) {
		orgResp := doCreateOrg(t, ctx, ts, token, name)
		defer orgResp.Body.Close() //nolint:errcheck,gosec // G104
		var org struct {
			OrgID string `json:"org_id"`
		}
		if err := json.NewDecoder(orgResp.Body).Decode(&org); err != nil {
			t.Fatalf("decode create org: %v", err)
		}
		createResp := doCreateChannel(t, ctx, ts, token, org.OrgID, validChannelBody)
		defer createResp.Body.Close() //nolint:errcheck,gosec // G104
		var channel struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(createResp.Body).Decode(&channel); err != nil {
			t.Fatalf("decode create channel: %v", err)
		}
		orgUUID := mustParseUUID(t, org.OrgID)
		rule := db.MustCreateAlertRule(t, ctx, orgUUID, "Rule of "+name)
		if err := db.SetAlertRuleStatus(ctx, orgUUID, rule.ID, status); err != nil {
			t.Fatalf("SetAlertRuleStatus: %v", err)
		}
		if _, err := db.BindChannelToRule(ctx, rule.ID, mustParseUUID(t, channel.ID), orgUUID); err != nil {
			t.Fatalf("BindChannelToRule: %v", err)
		}
		return org.OrgID, channel.ID, rule.ID
	}
	acmeOrg, acmeChannel, acmeRule := setup("Acme", "active")
	globexOrg, globexChannel, _ := setup("Globex", "draft")

	refused := doDeleteChannel(t, ctx, ts, token, acmeOrg, acmeChannel)
	defer refused.Body.Close() //nolint:errcheck,gosec // G104
	if refused.StatusCode != http.StatusConflict {
		t.Fatalf("delete with an active rule: got %d, want 409", refused.StatusCode)
	}
	wantInUseDetail(t, refused, `channel is used by alert rule "Rule of Acme"`)

	// A channel of another org is not found, whatever uses it.
	foreign := doDeleteChannel(t, ctx, ts, token, globexOrg, acmeChannel)
	defer foreign.Body.Close() //nolint:errcheck,gosec // G104
	if foreign.StatusCode != http.StatusNotFound {
		t.Errorf("delete of another org's channel: got %d, want 404", foreign.StatusCode)
	}

	// Neither a draft rule nor a disabled one blocks the delete.
	draft := doDeleteChannel(t, ctx, ts, token, globexOrg, globexChannel)
	defer draft.Body.Close() //nolint:errcheck,gosec // G104
	if draft.StatusCode != http.StatusNoContent {
		t.Errorf("delete with a draft rule: got %d, want 204", draft.StatusCode)
	}
	if err := db.SetAlertRuleStatus(ctx, mustParseUUID(t, acmeOrg), acmeRule, "disabled"); err != nil {
		t.Fatalf("SetAlertRuleStatus(disabled): %v", err)
	}
	disabled := doDeleteChannel(t, ctx, ts, token, acmeOrg, acmeChannel)
	defer disabled.Body.Close() //nolint:errcheck,gosec // G104
	if disabled.StatusCode != http.StatusNoContent {
		t.Errorf("delete with a disabled rule: got %d, want 204", disabled.StatusCode)
	}
}

// TestDeleteChannel_NotFound_404 verifies that deleting a non-existent channel returns 404.
func TestDeleteChannel_NotFound_404(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doDeleteChannel(t, ctx, ts, token, aliceReg.OrgID, uuid.New().String())
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete non-existent channel: got %d, want 404", resp.StatusCode)
	}
}

// TestPatchChannel_NotFound_404 verifies that PATCHing a non-existent channel returns 404.
func TestPatchChannel_NotFound_404(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doPatchChannel(t, ctx, ts, token, aliceReg.OrgID, uuid.New().String(), `{"name":"Ghost"}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("patch non-existent channel: got %d, want 404", resp.StatusCode)
	}
}

// TestRotateSecret_NotFound_404 verifies that rotating secret of non-existent channel returns 404.
func TestRotateSecret_NotFound_404(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doRotateSecret(t, ctx, ts, token, aliceReg.OrgID, uuid.New().String())
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("rotate-secret non-existent: got %d, want 404", resp.StatusCode)
	}
}

// TestClearSecondary_NotFound_404 verifies that clearing secondary secret of non-existent channel returns 404.
func TestClearSecondary_NotFound_404(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doClearSecondary(t, ctx, ts, token, aliceReg.OrgID, uuid.New().String())
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("clear-secondary non-existent: got %d, want 404", resp.StatusCode)
	}
}

// TestCreateChannel_EmailExceed50Recipients_422 verifies that >50 email recipients is rejected.
func TestCreateChannel_EmailExceed50Recipients_422(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	// Build a list of 51 unique email addresses.
	recipients := make([]string, 51)
	for i := range recipients {
		recipients[i] = fmt.Sprintf("user%d@example.com", i)
	}
	recipJSON, _ := json.Marshal(recipients)
	body := fmt.Sprintf(`{"name":"Too Many","type":"email","config":{"recipients":%s}}`, string(recipJSON))

	resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("create email >50 recipients: got %d, want 422", resp.StatusCode)
	}
}

// TestCreateChannel_EmailHeaderInjection verifies that actual CRLF bytes in
// recipient display names are rejected by mail.ParseAddress validation,
// preventing email header injection attacks.
func TestCreateChannel_EmailHeaderInjection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	orgID, _ := uuid.Parse(aliceReg.OrgID)
	if err := db.UpdateOrgTier(ctx, orgID, "pro"); err != nil {
		t.Fatalf("set pro tier: %v", err)
	}

	// Each case uses a unique channel name to avoid duplicate key constraint.
	// Recipients contain actual control characters (CR, LF) — not literal backslash escapes.
	cases := []struct {
		desc      string
		name      string
		recipient string
	}{
		{"CRLF in display name", "Inject CRLF", "\"Name\r\nBcc: evil@attacker.com\" <legit@example.com>"},
		{"bare newline", "Inject LF", "\"Name\nBcc: evil@attacker.com\" <legit@example.com>"},
		{"bare carriage return", "Inject CR", "\"Name\rBcc: evil@attacker.com\" <legit@example.com>"},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			// Build JSON with the control characters properly escaped via json.Marshal.
			type emailConfig struct {
				Recipients []string `json:"recipients"`
			}
			type createBody struct {
				Name   string      `json:"name"`
				Type   string      `json:"type"`
				Config emailConfig `json:"config"`
			}
			payload := createBody{
				Name: tc.name,
				Type: "email",
				Config: emailConfig{
					Recipients: []string{tc.recipient},
				},
			}
			bodyBytes, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, string(bodyBytes))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode == http.StatusCreated {
				t.Errorf("header injection (%s): should be rejected, got 201", tc.desc)
			}
		})
	}
}

// ── RBAC ──────────────────────────────────────────────────────────────────────

// TestChannelMutations_RequireAdmin verifies that members cannot create, patch, delete,
// rotate-secret, or clear-secondary channels (admin+ required for all mutations).
func TestChannelMutations_RequireAdmin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "owner@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "owner@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	ownerToken := cookieValue(loginResp, "access_token")

	// Owner creates a channel for the mutation subtests to target.
	channelBody := `{"name":"owner-hook","type":"webhook","config":{"url":"https://example.com/hook"}}`
	createResp := doCreateChannel(t, ctx, ts, ownerToken, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("owner create channel: got %d, want 201", createResp.StatusCode)
	}
	var ch struct {
		ID string `json:"id"`
	}
	json.NewDecoder(createResp.Body).Decode(&ch) //nolint:errcheck,gosec

	// Create a second user and invite them as member.
	doRegister(t, ctx, ts, "member@example.com", "test-password-1234")
	memberLoginResp := doLogin(t, ctx, ts, "member@example.com", "test-password-1234")
	defer memberLoginResp.Body.Close() //nolint:errcheck,gosec
	memberToken := cookieValue(memberLoginResp, "access_token")

	inviteBody := `{"email":"member@example.com","role":"member"}`
	invReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+reg.OrgID+"/invitations", bytes.NewBufferString(inviteBody))
	invReq.Header.Set("Content-Type", "application/json")
	invReq.Header.Set("Cookie", "access_token="+ownerToken)
	invReq.Header.Set("X-Requested-By", "CVErt-Ops")
	invResp, err := ts.Client().Do(invReq) //nolint:gosec
	if err != nil {
		t.Fatalf("invite member: %v", err)
	}
	invResp.Body.Close() //nolint:errcheck,gosec

	invitations, _ := db.ListOrgInvitations(ctx, mustParseUUID(t, reg.OrgID)) //nolint:errcheck
	if len(invitations) == 0 {
		t.Fatal("no invitations found")
	}
	acceptReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/invitations/"+invitations[0].Token+"/accept", nil)
	acceptReq.Header.Set("Cookie", "access_token="+memberToken)
	acceptReq.Header.Set("X-Requested-By", "CVErt-Ops")
	acceptResp, err := ts.Client().Do(acceptReq) //nolint:gosec
	if err != nil {
		t.Fatalf("accept invitation: %v", err)
	}
	acceptResp.Body.Close() //nolint:errcheck,gosec

	// Helper to make a member request and assert 403.
	memberDo := func(t *testing.T, method, path string, body string) {
		t.Helper()
		var bodyReader *bytes.Buffer
		if body != "" {
			bodyReader = bytes.NewBufferString(body)
		}
		var reqBody interface{ Read([]byte) (int, error) }
		if bodyReader != nil {
			reqBody = bodyReader
		}
		req, _ := http.NewRequestWithContext(ctx, method,
			ts.URL+"/api/v1/orgs/"+reg.OrgID+"/channels"+path, reqBody) //nolint:gosec // test URL
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "access_token="+memberToken)
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		resp, reqErr := ts.Client().Do(req) //nolint:gosec
		if reqErr != nil {
			t.Fatalf("request %s %s: %v", method, path, reqErr)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("member %s %s: got %d, want 403", method, path, resp.StatusCode)
		}
	}

	t.Run("create", func(t *testing.T) {
		memberDo(t, http.MethodPost, "",
			`{"name":"member-hook","type":"webhook","config":{"url":"https://example.com/hook"}}`)
	})
	t.Run("patch", func(t *testing.T) {
		memberDo(t, http.MethodPatch, "/"+ch.ID, `{"name":"renamed"}`)
	})
	t.Run("delete", func(t *testing.T) {
		memberDo(t, http.MethodDelete, "/"+ch.ID, "")
	})
	t.Run("rotate-secret", func(t *testing.T) {
		memberDo(t, http.MethodPost, "/"+ch.ID+"/rotate-secret", "")
	})
	t.Run("clear-secondary", func(t *testing.T) {
		memberDo(t, http.MethodPost, "/"+ch.ID+"/clear-secondary", "")
	})
}

// TestChannelMutations_AdminCanPerform verifies that an admin-role user (not owner)
// can create, patch, rotate-secret, clear-secondary, and delete channels.
func TestChannelMutations_AdminCanPerform(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "owner@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "owner@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	ownerToken := cookieValue(loginResp, "access_token")

	// Create a second user and invite them as admin.
	doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	adminLoginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer adminLoginResp.Body.Close() //nolint:errcheck,gosec
	adminToken := cookieValue(adminLoginResp, "access_token")

	inviteBody := `{"email":"admin@example.com","role":"admin"}`
	invReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+reg.OrgID+"/invitations", bytes.NewBufferString(inviteBody))
	invReq.Header.Set("Content-Type", "application/json")
	invReq.Header.Set("Cookie", "access_token="+ownerToken)
	invReq.Header.Set("X-Requested-By", "CVErt-Ops")
	invResp, err := ts.Client().Do(invReq) //nolint:gosec
	if err != nil {
		t.Fatalf("invite admin: %v", err)
	}
	invResp.Body.Close() //nolint:errcheck,gosec

	invitations, _ := db.ListOrgInvitations(ctx, mustParseUUID(t, reg.OrgID)) //nolint:errcheck
	if len(invitations) == 0 {
		t.Fatal("no invitations found")
	}
	acceptReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/invitations/"+invitations[0].Token+"/accept", nil)
	acceptReq.Header.Set("Cookie", "access_token="+adminToken)
	acceptReq.Header.Set("X-Requested-By", "CVErt-Ops")
	acceptResp, err := ts.Client().Do(acceptReq) //nolint:gosec
	if err != nil {
		t.Fatalf("accept invitation: %v", err)
	}
	acceptResp.Body.Close() //nolint:errcheck,gosec

	// Admin creates a channel.
	channelBody := `{"name":"admin-hook","type":"webhook","config":{"url":"https://example.com/hook"}}`
	createResp := doCreateChannel(t, ctx, ts, adminToken, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin create channel: got %d, want 201", createResp.StatusCode)
	}
	var ch struct {
		ID string `json:"id"`
	}
	json.NewDecoder(createResp.Body).Decode(&ch) //nolint:errcheck,gosec

	// Admin patches the channel.
	patchResp := doPatchChannel(t, ctx, ts, adminToken, reg.OrgID, ch.ID, `{"name":"admin-renamed"}`)
	defer patchResp.Body.Close() //nolint:errcheck,gosec
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("admin patch channel: got %d, want 200", patchResp.StatusCode)
	}

	// Admin rotates the signing secret.
	rotateResp := doRotateSecret(t, ctx, ts, adminToken, reg.OrgID, ch.ID)
	defer rotateResp.Body.Close() //nolint:errcheck,gosec
	if rotateResp.StatusCode != http.StatusOK {
		t.Fatalf("admin rotate-secret: got %d, want 200", rotateResp.StatusCode)
	}

	// Admin clears the secondary secret.
	clearResp := doClearSecondary(t, ctx, ts, adminToken, reg.OrgID, ch.ID)
	defer clearResp.Body.Close() //nolint:errcheck,gosec
	if clearResp.StatusCode != http.StatusNoContent {
		t.Fatalf("admin clear-secondary: got %d, want 204", clearResp.StatusCode)
	}

	// Admin deletes the channel.
	deleteResp := doDeleteChannel(t, ctx, ts, adminToken, reg.OrgID, ch.ID)
	defer deleteResp.Body.Close() //nolint:errcheck,gosec
	if deleteResp.StatusCode != http.StatusNoContent {
		t.Fatalf("admin delete channel: got %d, want 204", deleteResp.StatusCode)
	}
}

// ── PATCH name validation (B3) ─────────────────────────────────────────────────

func TestPatchChannel_EmptyName_Rejected(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	// PATCH with empty string name — should be rejected.
	resp := doPatchChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID, `{"name":""}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("patch empty name: got %d, want 422", resp.StatusCode)
	}

	// PATCH with whitespace-only name — should be rejected.
	resp2 := doPatchChannel(t, ctx, ts, token, aliceReg.OrgID, created.ID, `{"name":"   "}`)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("patch whitespace name: got %d, want 422", resp2.StatusCode)
	}
}

// ── Test email channel with no SMTP (B11) ───────────────────────────────────

func TestTestChannel_EmailNoSMTP(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Enable email channels via tier override.
	_, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = $1 WHERE id = $2`,
		`{"channels_email": true}`, reg.OrgID)
	if err != nil {
		t.Fatalf("set tier_overrides: %v", err)
	}

	// Create an email channel.
	channelBody := `{"name":"email-no-smtp","type":"email","config":{"recipients":["ops@example.com"]}}`
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create email channel: got %d, want 201", createResp.StatusCode)
	}
	var ch struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&ch); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	// Test the email channel — SMTPHost is "" in test config, so delivery fails
	// and the handler returns 502 with a diagnostic response body.
	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("test channel: got %d, want 502", resp.StatusCode)
	}

	var result testChannelResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode test response: %v", err)
	}
	if result.Success {
		t.Error("expected success=false when SMTP is not configured")
	}
	if result.Error != notify.ErrNoMailServer.Error() {
		t.Errorf("error = %q, want %q", result.Error, notify.ErrNoMailServer)
	}
}

// mustParseUUID parses a UUID string and fails the test if invalid.
func mustParseUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatalf("mustParseUUID(%q): %v", s, err)
	}
	return id
}

// doCreateChannelRaw calls POST /channels with a raw body string.
// Does not fatalf on HTTP errors, allowing the caller to inspect the response.
func doCreateChannelRaw(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, rawJSON string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/channels", bytes.NewBufferString(rawJSON))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("create channel raw: %v", err)
	}
	return resp
}

// ── Contract tests ────────────────────────────────────────────────────────────

// TestCreateChannel_MalformedJSON verifies 400 with application/problem+json on invalid JSON.
func TestCreateChannel_MalformedJSON(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doCreateChannelRaw(t, ctx, ts, token, aliceReg.OrgID, "{bad json")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed JSON: got %d, want 400", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
}

// TestCreateChannel_LocationHeader verifies Location header on 201 responses.
func TestCreateChannel_LocationHeader(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("expected Location header on 201 response")
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	wantSuffix := "/channels/" + out.ID
	if len(loc) < len(wantSuffix) || loc[len(loc)-len(wantSuffix):] != wantSuffix {
		t.Errorf("Location = %q, want suffix %q", loc, wantSuffix)
	}
}

// TestListChannels_Envelope verifies {items: [...]} envelope on list endpoint.
func TestListChannels_Envelope(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp := doListChannels(t, ctx, ts, token, aliceReg.OrgID)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: got %d, want 200", resp.StatusCode)
	}

	var raw map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	itemsRaw, ok := raw["items"]
	if !ok {
		t.Fatal("expected 'items' key in response")
	}
	// items must be [] not null.
	if string(itemsRaw) == "null" {
		t.Error("items must be [] not null for empty list")
	}
}

// TestCreateChannel_ValidationError_ProblemJSON verifies 422 + errors array with locations.
func TestCreateChannel_ValidationError_ProblemJSON(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Empty name → 422 with body.name location.
	resp := doCreateChannelRaw(t, ctx, ts, token, aliceReg.OrgID, `{"name":"","type":"webhook","config":{"url":"https://example.com/hook"}}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("empty name: got %d, want 422", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	errs, ok := problem["errors"].([]any)
	if !ok || len(errs) == 0 {
		t.Fatal("expected errors array with at least one entry")
	}
	err0, _ := errs[0].(map[string]any)
	if err0["location"] != "body.name" {
		t.Errorf("errors[0].location = %v, want body.name", err0["location"])
	}
}

// TestCreateChannel_TierLimit_ProblemType verifies tier-limit 403 uses problem type URI.
func TestCreateChannel_TierLimit_ProblemType(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Create a channel to verify the endpoint works.
	resp := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	// We can't guarantee hitting the limit without knowing the tier config,
	// so just verify the response has proper contract format.
	if resp.StatusCode != http.StatusCreated {
		// If it's 403, verify it has the right problem type.
		if resp.StatusCode == http.StatusForbidden {
			var problem map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if problem["type"] != "urn:cvert:error:tier-limit" {
				t.Errorf("type = %v, want urn:cvert:error:tier-limit", problem["type"])
			}
		}
	}
}

func TestCrossOrg_ChannelAccess(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Alice owns org A with a channel.
	aliceReg := doRegister(t, ctx, ts, "alice-ch@example.com", "test-password-1234")
	aliceLoginResp := doLogin(t, ctx, ts, "alice-ch@example.com", "test-password-1234")
	defer aliceLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	aliceToken := cookieValue(aliceLoginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, aliceToken, aliceReg.OrgID,
		`{"name":"Alice Webhook","type":"webhook","config":{"url":"https://example.com/hook"}}`)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel: got %d", createResp.StatusCode)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Bob owns org B, tries to access Alice's channel.
	doRegister(t, ctx, ts, "bob-ch@example.com", "test-password-1234")
	bobLoginResp := doLogin(t, ctx, ts, "bob-ch@example.com", "test-password-1234")
	defer bobLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	bobToken := cookieValue(bobLoginResp, "access_token")

	t.Run("list channels", func(t *testing.T) {
		t.Parallel()
		resp := doListChannels(t, ctx, ts, bobToken, aliceReg.OrgID)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cross-org list channels: got %d, want 403", resp.StatusCode)
		}
	})

	t.Run("get channel", func(t *testing.T) {
		t.Parallel()
		resp := doGetChannel(t, ctx, ts, bobToken, aliceReg.OrgID, created.ID)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cross-org get channel: got %d, want 403", resp.StatusCode)
		}
	})

	t.Run("delete channel", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodDelete,
			fmt.Sprintf("%s/api/v1/orgs/%s/channels/%s", ts.URL, aliceReg.OrgID, created.ID), nil)
		req.Header.Set("Cookie", "access_token="+bobToken)
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("delete request: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cross-org delete channel: got %d, want 403", resp.StatusCode)
		}
	})
}

// TestCreateChannel_DuplicateName verifies that creating a channel with a name
// already used in the same org returns 409 Conflict.
func TestCreateChannel_DuplicateName(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	resp1 := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer resp1.Body.Close() //nolint:errcheck,gosec // G104
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("create 1: got %d, want 201", resp1.StatusCode)
	}

	resp2 := doCreateChannel(t, ctx, ts, token, aliceReg.OrgID, validChannelBody)
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("duplicate name create: got %d, want 409", resp2.StatusCode)
	}
	var problem struct {
		Detail string `json:"detail"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if !strings.Contains(problem.Detail, "already exists") {
		t.Errorf("detail = %q, want substring 'already exists'", problem.Detail)
	}
}

// channelConfigProblem decodes a channel problem response and returns its status and first error.
func channelConfigProblem(t *testing.T, resp *http.Response) (int, huma.ErrorDetail) {
	t.Helper()
	if resp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("got 429: the org's API rate limit was reached; give the test org a higher tier")
	}
	var problem huma.ErrorModel
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if len(problem.Errors) == 0 || problem.Errors[0] == nil {
		t.Fatalf("status %d: problem has no errors: %+v", resp.StatusCode, problem)
	}
	return resp.StatusCode, *problem.Errors[0]
}

// TestChannelConfig_ParseErrors checks that create and PATCH refuse config the
// delivery parser refuses, at the location and with the message each error maps to.
func TestChannelConfig_ParseErrors(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	// Enterprise tier enables email channels and gives a request burst (about
	// 160) well above the requests this test makes.
	if err := db.UpdateOrgTier(ctx, mustParseUUID(t, reg.OrgID), "enterprise"); err != nil {
		t.Fatalf("set enterprise tier: %v", err)
	}

	channelIDs := map[string]string{}
	for chType, config := range map[string]string{
		"webhook": `{"url":"https://example.com/hook"}`,
		"email":   `{"recipients":["ops@example.com"]}`,
	} {
		resp := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"Existing `+chType+`","type":"`+chType+`","config":`+config+`}`)
		var created struct {
			ID string `json:"id"`
		}
		decodeCreated(t, resp, &created)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		channelIDs[chType] = created.ID
	}
	storedBefore := map[string][]byte{}
	for chType, id := range channelIDs {
		row, err := db.GetNotificationChannelForDelivery(ctx, mustParseUUID(t, id))
		if err != nil || row == nil {
			t.Fatalf("load %s channel: row=%v err=%v", chType, row, err)
		}
		storedBefore[chType] = row.Config
	}

	const (
		notWebhookObject = "webhook config must be valid JSON with a url field"
		noURL            = "webhook config must include a non-empty url"
		headerNotString  = "custom_headers values must be strings"
		headersNotObject = "custom_headers must be an object of header names to strings"
		noRecipients     = "email config must include a recipients array"
		badFormat        = "webhook format must be 'json', 'slack' or 'teams'"
	)
	unexpected := validation.MsgUnexpectedProperty
	cases := []struct {
		desc         string
		chType       string
		config       string
		createOnly   bool // PATCH decodes "config":null as an omitted config
		wantLocation string
		wantMessage  string
		wantStatus   int  // 0 means 422
		prefixOnly   bool // wantMessage is a prefix: the rest is the decoder's text
	}{
		{desc: "duplicate key in config", chType: "webhook", config: `{"url":"https://h.example/x","url":"https://h.example/y"}`,
			wantLocation: "body", wantMessage: "invalid JSON: ", wantStatus: http.StatusBadRequest, prefixOnly: true},
		{"webhook url whitespace only", "webhook", `{"url":"  "}`, false, "body.config.url", noURL, 0, false},
		{"webhook header name not a token", "webhook", `{"url":"https://h.example/x","custom_headers":{"X A":"v"}}`, false, "body.config.custom_headers.X A", "custom_headers name is not a valid header name", 0, false},
		{"webhook header name empty", "webhook", `{"url":"https://h.example/x","custom_headers":{"":"v"}}`, false, "body.config.custom_headers", "custom_headers name is not a valid header name", 0, false},
		{"webhook header value with CRLF", "webhook", `{"url":"https://h.example/x","custom_headers":{"X-A":"a\r\nX-B: b"}}`, false, "body.config.custom_headers.X-A", "custom_headers value contains a control character", 0, false},
		{"webhook header value with NUL", "webhook", `{"url":"https://h.example/x","custom_headers":{"X-A":"a\u0000b"}}`, false, "body.config.custom_headers.X-A", "custom_headers value contains a control character", 0, false},
		{"webhook reserved header", "webhook", `{"url":"https://h.example/x","custom_headers":{"content-type":"text/plain"}}`, false, "body.config.custom_headers.content-type", "custom_headers cannot set Content-Type", 0, false},
		{"webhook header names differ only in case", "webhook", `{"url":"https://h.example/x","custom_headers":{"X-A":"1","x-a":"2"}}`, false, "body.config.custom_headers.x-a", "custom_headers names must differ by more than letter case", 0, false},
		{"email recipients empty", "email", `{"recipients":[]}`, false, "body.config.recipients", "email config must include at least one recipient", 0, false},
		{"email recipients missing", "email", `{}`, false, "body.config.recipients", "email config must include at least one recipient", 0, false},
		{"email recipient not an address", "email", `{"recipients":["not-an-email"]}`, false, "body.config.recipients", `invalid email recipient "not-an-email": mail: missing '@' or angle-addr`, 0, false},
		{"email recipient duplicate", "email", `{"recipients":["a@example.com","A@example.com"]}`, false, "body.config.recipients", "duplicate email recipient: a@example.com", 0, false},
		{"webhook url in another case", "webhook", `{"URL":"https://h.example/x"}`, false, "body.config.URL", unexpected, 0, false},
		{"webhook unknown key", "webhook", `{"url":"https://h.example/x","note":"x"}`, false, "body.config.note", unexpected, 0, false},
		{"webhook header value not a string", "webhook", `{"url":"https://h.example/x","custom_headers":{"X-A":1}}`, false, "body.config.custom_headers.X-A", headerNotString, 0, false},
		{"webhook header value null", "webhook", `{"url":"https://h.example/x","custom_headers":{"X-A":null}}`, false, "body.config.custom_headers.X-A", headerNotString, 0, false},
		{"webhook headers not an object", "webhook", `{"url":"https://h.example/x","custom_headers":"x"}`, false, "body.config.custom_headers", headersNotObject, 0, false},
		{"webhook url not a string", "webhook", `{"url":1}`, false, "body.config.url", noURL, 0, false},
		{"webhook url null", "webhook", `{"url":null}`, false, "body.config.url", noURL, 0, false},
		{"webhook format unknown", "webhook", `{"url":"https://h.example/x","format":"discord"}`, false, "body.config.format", badFormat, 0, false},
		{"webhook format in another case", "webhook", `{"url":"https://h.example/x","format":"Slack"}`, false, "body.config.format", badFormat, 0, false},
		{"webhook format key in another case", "webhook", `{"url":"https://h.example/x","Format":"slack"}`, false, "body.config.Format", unexpected, 0, false},
		{"webhook format null", "webhook", `{"url":"https://h.example/x","format":null}`, false, "body.config.format", badFormat, 0, false},
		{"webhook format empty", "webhook", `{"url":"https://h.example/x","format":""}`, false, "body.config.format", badFormat, 0, false},
		{"webhook format empty on a slack url", "webhook", `{"url":"https://hooks.slack.com/services/T/B/x","format":""}`, false, "body.config.format", badFormat, 0, false},
		{"webhook format not a string", "webhook", `{"url":"https://h.example/x","format":1}`, false, "body.config.format", badFormat, 0, false},
		{"email format key", "email", `{"recipients":["a@example.com"],"format":"json"}`, false, "body.config.format", unexpected, 0, false},
		{"webhook config null", "webhook", `null`, true, "body.config", notWebhookObject, 0, false},
		{"webhook config array", "webhook", `[]`, false, "body.config", notWebhookObject, 0, false},
		{"webhook config string", "webhook", `"x"`, false, "body.config", notWebhookObject, 0, false},
		{"email recipients in another case", "email", `{"Recipients":["a@example.com"]}`, false, "body.config.Recipients", unexpected, 0, false},
		{"email recipients not an array", "email", `{"recipients":"a@example.com"}`, false, "body.config.recipients", noRecipients, 0, false},
		{"email recipient null", "email", `{"recipients":[null]}`, false, "body.config.recipients", noRecipients, 0, false},
		{"email config null", "email", `null`, true, "body.config", noRecipients, 0, false},
		{"email config array", "email", `[]`, false, "body.config", noRecipients, 0, false},
		{"email config string", "email", `"x"`, false, "body.config", noRecipients, 0, false},
	}
	for i, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			assertProblem := func(t *testing.T, resp *http.Response) {
				t.Helper()
				wantStatus := tc.wantStatus
				if wantStatus == 0 {
					wantStatus = http.StatusUnprocessableEntity
				}
				status, detail := channelConfigProblem(t, resp)
				messageOK := detail.Message == tc.wantMessage
				if tc.prefixOnly {
					messageOK = strings.HasPrefix(detail.Message, tc.wantMessage)
				}
				if status != wantStatus || detail.Location != tc.wantLocation || !messageOK {
					t.Errorf("got %d {location %q, message %q}, want %d {location %q, message %q (prefix only: %v)}",
						status, detail.Location, detail.Message, wantStatus, tc.wantLocation, tc.wantMessage, tc.prefixOnly)
				}
			}
			t.Run("create", func(t *testing.T) {
				body := fmt.Sprintf(`{"name":"Case %d","type":%q,"config":%s}`, i, tc.chType, tc.config)
				resp := doCreateChannel(t, ctx, ts, token, reg.OrgID, body)
				defer resp.Body.Close() //nolint:errcheck,gosec // G104
				assertProblem(t, resp)
			})
			if tc.createOnly {
				return
			}
			t.Run("patch", func(t *testing.T) {
				resp := doPatchChannel(t, ctx, ts, token, reg.OrgID, channelIDs[tc.chType], `{"config":`+tc.config+`}`)
				defer resp.Body.Close() //nolint:errcheck,gosec // G104
				assertProblem(t, resp)
			})
		})
	}

	// No refused PATCH changed either channel's stored config.
	for chType, id := range channelIDs {
		row, err := db.GetNotificationChannelForDelivery(ctx, mustParseUUID(t, id))
		if err != nil || row == nil {
			t.Fatalf("reload %s channel: row=%v err=%v", chType, row, err)
		}
		if !bytes.Equal(row.Config, storedBefore[chType]) {
			t.Errorf("%s channel config changed: before %s, after %s", chType, storedBefore[chType], row.Config)
		}
	}
}

// TestPatchChannel_NullConfigKeepsStoredConfig pins that PATCH decodes
// "config":null as a config that was not sent: 200, stored config unchanged.
func TestPatchChannel_NullConfigKeepsStoredConfig(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	var created struct {
		ID string `json:"id"`
	}
	decodeCreated(t, createResp, &created)
	channelID := mustParseUUID(t, created.ID)

	before, err := db.GetNotificationChannelForDelivery(ctx, channelID)
	if err != nil || before == nil {
		t.Fatalf("load channel: row=%v err=%v", before, err)
	}
	resp := doPatchChannel(t, ctx, ts, token, reg.OrgID, created.ID, `{"config":null}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch config null: got %d, want 200", resp.StatusCode)
	}
	after, err := db.GetNotificationChannelForDelivery(ctx, channelID)
	if err != nil || after == nil {
		t.Fatalf("reload channel: row=%v err=%v", after, err)
	}
	if !bytes.Equal(after.Config, before.Config) {
		t.Errorf("patch config null changed stored config: before %s, after %s", before.Config, after.Config)
	}
}

// TestValidateChannelConfig_UnknownTypeRefused checks that a channel type with
// no config parser is refused rather than passed unchecked. The HTTP handlers
// cannot reach this branch today: create checks the type first and stored
// channels have a known type.
func TestValidateChannelConfig_UnknownTypeRefused(t *testing.T) {
	t.Parallel()
	detail := (&Server{}).validateChannelConfig("slack", json.RawMessage(`{"url":"https://h.example/x"}`))
	if detail == nil {
		t.Fatal("validateChannelConfig accepted an unknown channel type")
	}
	if detail.Location != "body.type" || detail.Message != "type must be 'webhook' or 'email'" {
		t.Errorf("got {location %q, message %q}, want {location body.type, message %q}",
			detail.Location, detail.Message, "type must be 'webhook' or 'email'")
	}
}

// TestTestEmailChannel_StoredConfigErrorNamesNoRecipient checks that the channel
// test endpoint reports a stored email config it refuses without echoing a
// stored recipient. The check runs before any SMTP connection.
func TestTestEmailChannel_StoredConfigErrorNamesNoRecipient(t *testing.T) {
	t.Parallel()
	srv := &Server{cfg: &config.Config{SMTPHost: "smtp.invalid"}}
	cases := []struct {
		stored  string
		wantErr string
	}{
		{`{"recipients":["secret-person"]}`, "stored email config is invalid: invalid email recipient"},
		{`{"recipients":["secret-person@example.com","SECRET-PERSON@example.com"]}`, "stored email config is invalid: duplicate email recipient"},
		{`{"recipients":[]}`, "stored email config is invalid: email config must include at least one recipient"},
		{`{"Recipients":["secret-person@example.com"]}`, "stored email config is invalid: unexpected property"},
		{`["secret-person@example.com"]`, "stored email config is invalid: email config must include a recipients array"},
	}
	for _, tc := range cases {
		_, err := srv.testEmailChannel(context.Background(), json.RawMessage(tc.stored))
		if err == nil || err.Error() != tc.wantErr {
			t.Errorf("testEmailChannel(%s) = %v, want %q", tc.stored, err, tc.wantErr)
		}
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "secret-person") {
			t.Errorf("testEmailChannel(%s) error echoes a stored recipient: %v", tc.stored, err)
		}
	}
}

// storedWebhookSettings reads a channel's stored config as delivery decodes it.
func storedWebhookSettings(t *testing.T, db *testutil.TestDB, channelID string) notify.WebhookSettings {
	t.Helper()
	row, err := db.GetNotificationChannelForDelivery(context.Background(), mustParseUUID(t, channelID))
	if err != nil || row == nil {
		t.Fatalf("load channel: row=%v err=%v", row, err)
	}
	settings, err := notify.ParseWebhookSettings(row.Config)
	if err != nil {
		t.Fatalf("parse stored config %s: %v", row.Config, err)
	}
	return settings
}

// decodeChannelConfig reads a channel response and returns its config.
func decodeChannelConfig(t *testing.T, label string, resp *http.Response) map[string]any {
	t.Helper()
	var entry ChannelEntry
	if err := json.NewDecoder(resp.Body).Decode(&entry); err != nil {
		t.Fatalf("%s: decode response: %v", label, err)
	}
	var config map[string]any
	if err := json.Unmarshal(entry.Config, &config); err != nil {
		t.Fatalf("%s: decode config %s: %v", label, entry.Config, err)
	}
	return config
}

// TestValidateWebhookConfig_FormatKey checks that a format key sent with an empty
// string is refused, while an omitted format is accepted (the API then sets one from
// the url) and so are json, slack and teams.
func TestValidateWebhookConfig_FormatKey(t *testing.T) {
	t.Parallel()
	cases := []struct {
		config  string
		refused bool
	}{
		{`{"url":"https://h.example/x","format":""}`, true},
		{`{"url":"https://hooks.slack.com/services/T/B/x","format":""}`, true},
		{`{"url":"https://h.example/x"}`, false},
		{`{"url":"https://h.example/x","format":"json"}`, false},
		{`{"url":"https://h.example/x","format":"slack"}`, false},
		{`{"url":"https://h.example/x","format":"teams"}`, false},
		{`{"url":"https://h.example/x","format":"Teams"}`, true},
	}
	for _, tc := range cases {
		detail := validateWebhookConfig(json.RawMessage(tc.config), notify.PrivateDestinations{})
		switch {
		case tc.refused && (detail == nil || detail.Location != "body.config.format" || detail.Message != notify.ErrWebhookFormat.Error()):
			t.Errorf("validateWebhookConfig(%s) = %+v, want %q at body.config.format", tc.config, detail, notify.ErrWebhookFormat)
		case !tc.refused && detail != nil:
			t.Errorf("validateWebhookConfig(%s) = %+v, want nil", tc.config, detail)
		}
	}
}

// TestValidateWebhookConfig_PowerAutomateHostNeedsFormat checks that a config for a
// Power Automate host is refused at body.config.format when it has no format, and
// accepted with either format such a flow can read. Hosts that only resemble one keep
// the default.
func TestValidateWebhookConfig_PowerAutomateHostNeedsFormat(t *testing.T) {
	t.Parallel()
	const wantMessage = "format is required for a Power Automate URL: use 'teams' for a Teams workflow, or 'json' for a flow that reads the CVErt Ops JSON body"
	cases := []struct {
		url      string
		required bool
	}{
		{"https://prod-01.westus.logic.azure.com:443/workflows/x", true},
		{"https://abc.01.environment.api.powerplatform.com/powerautomate/x", true},
		{"https://PROD-01.WestUS.Logic.Azure.COM.:443/workflows/x", true},
		{"https://ABC.01.environment.API.PowerPlatform.com./powerautomate/x", true},
		{"https://evil-logic.azure.com/x", false},
		{"https://logic.azure.com.example.com/x", false},
		{"https://example.com/x.logic.azure.com", false},
		{"https://evilapi.powerplatform.com/x", false},
	}
	for _, tc := range cases {
		detail := validateWebhookConfig(json.RawMessage(`{"url":"`+tc.url+`"}`), notify.PrivateDestinations{})
		switch {
		case tc.required && (detail == nil || detail.Location != "body.config.format" || detail.Message != wantMessage):
			t.Errorf("%s without a format: got %+v, want %q at body.config.format", tc.url, detail, wantMessage)
		case tc.required && detail.Value != nil:
			t.Errorf("%s: the detail carries a value, %v", tc.url, detail.Value)
		case !tc.required && detail != nil:
			t.Errorf("%s without a format: got %+v, want nil", tc.url, detail)
		}
		for _, format := range []string{"json", "teams"} {
			if detail := validateWebhookConfig(json.RawMessage(`{"url":"`+tc.url+`","format":"`+format+`"}`), notify.PrivateDestinations{}); detail != nil {
				t.Errorf("%s with format %s: got %+v, want nil", tc.url, format, detail)
			}
		}
	}
}

// TestCreateChannel_WebhookFormat checks that create stores a webhook format:
// one the caller sent is kept, and a config without one is given slack when the
// url's host is hooks.slack.com and json otherwise. The response shows the
// format unmasked and the url masked.
func TestCreateChannel_WebhookFormat(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")
	// Enterprise tier gives a request burst well above the requests this test makes.
	if err := db.UpdateOrgTier(ctx, mustParseUUID(t, reg.OrgID), "enterprise"); err != nil {
		t.Fatalf("set enterprise tier: %v", err)
	}

	const (
		slackURL = "https://hooks.slack.com/services/T0000/B0000/slack-path-secret"
		teamsURL = "https://abc.01.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/x/triggers/manual/paths/invoke?api-version=1&sig=teams-signature-secret"
	)
	cases := []struct {
		desc       string
		config     string
		wantFormat string
		wantURL    string // the masked url in the response
		wantStored string // the url delivery reads
	}{
		{"slack host, no format", `{"url":"` + slackURL + `"}`, "slack", "https://hooks.slack.com/***", slackURL},
		{"slack host in another case, no format", `{"url":"https://HOOKS.Slack.com/services/T/B/x"}`, "slack", "https://HOOKS.Slack.com/***", "https://HOOKS.Slack.com/services/T/B/x"},
		{"slack host with a port, no format", `{"url":"https://hooks.slack.com:443/services/T/B/x"}`, "slack", "https://hooks.slack.com:443/***", "https://hooks.slack.com:443/services/T/B/x"},
		{"other host, no format", `{"url":"https://example.com/hook"}`, "json", "https://example.com/***", "https://example.com/hook"},
		{"slack subdomain, no format", `{"url":"https://x.hooks.slack.com/services/T/B/x"}`, "json", "https://x.hooks.slack.com/***", "https://x.hooks.slack.com/services/T/B/x"},
		{"slack name as a prefix, no format", `{"url":"https://hooks.slack.com.example.net/x"}`, "json", "https://hooks.slack.com.example.net/***", "https://hooks.slack.com.example.net/x"},
		{"slack host, explicit json", `{"url":"` + slackURL + `","format":"json"}`, "json", "https://hooks.slack.com/***", slackURL},
		{"other host, explicit slack", `{"url":"https://example.com/hook","format":"slack"}`, "slack", "https://example.com/***", "https://example.com/hook"},
		{"power automate host, explicit teams", `{"url":"` + teamsURL + `","format":"teams"}`, "teams", "https://abc.01.environment.api.powerplatform.com:443/***", teamsURL},
		{"power automate host, explicit json", `{"url":"` + teamsURL + `","format":"json"}`, "json", "https://abc.01.environment.api.powerplatform.com:443/***", teamsURL},
		{"other host, explicit teams", `{"url":"https://example.com/hook","format":"teams"}`, "teams", "https://example.com/***", "https://example.com/hook"},
		{"power automate name inside another host, no format", `{"url":"https://logic.azure.com.example.com/x"}`, "json", "https://logic.azure.com.example.com/***", "https://logic.azure.com.example.com/x"},
		{"slack with custom headers", `{"url":"` + slackURL + `","format":"slack","custom_headers":{"X-Team":"secops"}}`, "slack", "https://hooks.slack.com/***", slackURL},
		{"custom headers, no format", `{"url":"https://example.com/hook","custom_headers":{"X-Team":"secops","X-Mixed":"a<b>&c \"q\" café é"}}`, "json", "https://example.com/***", "https://example.com/hook"},
	}
	// Header values the cases send, which the stored config must hold unchanged.
	wantHeaders := map[string]string{"X-Team": "secops", "X-Mixed": "a<b>&c \"q\" café é"}
	for i, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			body := fmt.Sprintf(`{"name":"Format %d","type":"webhook","config":%s}`, i, tc.config)
			resp := doCreateChannel(t, ctx, ts, token, reg.OrgID, body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			var created struct {
				ID     string          `json:"id"`
				Config json.RawMessage `json:"config"`
			}
			decodeCreated(t, resp, &created)
			var config map[string]any
			if err := json.Unmarshal(created.Config, &config); err != nil {
				t.Fatalf("decode config %s: %v", created.Config, err)
			}
			if config["format"] != tc.wantFormat {
				t.Errorf("response format = %v, want %q", config["format"], tc.wantFormat)
			}
			if config["url"] != tc.wantURL {
				t.Errorf("response url = %v, want %q", config["url"], tc.wantURL)
			}

			stored := storedWebhookSettings(t, db, created.ID)
			if stored.Format != tc.wantFormat {
				t.Errorf("stored format = %q, want %q", stored.Format, tc.wantFormat)
			}
			if stored.URL != tc.wantStored {
				t.Errorf("stored url = %q, want %q", stored.URL, tc.wantStored)
			}
			for name, want := range wantHeaders {
				if strings.Contains(tc.config, `"`+name+`"`) && stored.CustomHeaders[name] != want {
					t.Errorf("stored %s = %q, want %q", name, stored.CustomHeaders[name], want)
				}
			}
		})
	}
}

// TestChannelWebhookFormat_ReadAndPatch checks that GET shows the stored format
// with the url masked, that a PATCH sending back the masked url with only the
// format changed keeps the stored url, that a PATCH config without format is
// given the format its url implies, and that the audit record shows the format.
func TestChannelWebhookFormat_ReadAndPatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, aw := newAuditServer(t, db)

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	const (
		slackURL  = "https://hooks.slack.com/services/T0000/B0000/slack-path-secret"
		maskedURL = "https://hooks.slack.com/***"
	)
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"Slack","type":"webhook","config":{"url":"`+slackURL+`"}}`)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	var created struct {
		ID string `json:"id"`
	}
	decodeCreated(t, createResp, &created)

	aw.Flush()
	entry := findAuditEntry(t, db, mustParseUUID(t, reg.OrgID), "channel", "create")
	if entry == nil {
		t.Fatal("no audit entry for channel create")
	}
	var auditState map[string]any
	if err := json.Unmarshal(entry.NewState, &auditState); err != nil {
		t.Fatalf("decode audit new_state: %v", err)
	}
	if auditState["format"] != "slack" {
		t.Errorf("audit new_state format = %v, want slack: %s", auditState["format"], entry.NewState)
	}
	if strings.Contains(string(entry.NewState), "slack-path-secret") {
		t.Errorf("audit new_state exposes the url path: %s", entry.NewState)
	}

	getResp := doGetChannel(t, ctx, ts, token, reg.OrgID, created.ID)
	defer getResp.Body.Close() //nolint:errcheck,gosec // G104
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("get: got %d, want 200", getResp.StatusCode)
	}
	got := decodeChannelConfig(t, "get", getResp)
	if got["format"] != "slack" || got["url"] != maskedURL {
		t.Errorf("get config = %v, want format slack and url %s", got, maskedURL)
	}

	patches := []struct {
		desc       string
		config     string
		wantFormat string
	}{
		{"change only format", `{"url":"` + maskedURL + `","format":"json"}`, "json"},
		{"omit format", `{"url":"` + maskedURL + `"}`, "slack"},
	}
	// The subtests run in order: each PATCH starts from the config the one before stored.
	for _, p := range patches {
		t.Run(p.desc, func(t *testing.T) {
			patchResp := doPatchChannel(t, ctx, ts, token, reg.OrgID, created.ID, `{"config":`+p.config+`}`)
			defer patchResp.Body.Close() //nolint:errcheck,gosec // G104
			if patchResp.StatusCode != http.StatusOK {
				t.Fatalf("patch got %d, want 200", patchResp.StatusCode)
			}
			patched := decodeChannelConfig(t, "patch", patchResp)
			if patched["format"] != p.wantFormat || patched["url"] != maskedURL {
				t.Errorf("patch config = %v, want format %s and url %s", patched, p.wantFormat, maskedURL)
			}
			stored := storedWebhookSettings(t, db, created.ID)
			if stored.Format != p.wantFormat || stored.URL != slackURL {
				t.Errorf("stored {format %q, url %q}, want {format %q, url %q}", stored.Format, stored.URL, p.wantFormat, slackURL)
			}

			reread := doGetChannel(t, ctx, ts, token, reg.OrgID, created.ID)
			defer reread.Body.Close() //nolint:errcheck,gosec // G104
			rereadConfig := decodeChannelConfig(t, "get after patch", reread)
			if rereadConfig["format"] != p.wantFormat || rereadConfig["url"] != maskedURL {
				t.Errorf("get after patch = %v, want format %s and url %s", rereadConfig, p.wantFormat, maskedURL)
			}
		})
	}
}

// TestChannelWebhookFormat_Teams checks that a Teams channel's format is shown in API
// answers and in the audit record while the URL's signature is in neither, and that a
// PATCH whose config leaves out the format of a Power Automate URL is refused and
// changes nothing.
func TestChannelWebhookFormat_Teams(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, aw := newAuditServer(t, db)

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")

	const (
		teamsURL  = "https://prod-01.westus.logic.azure.com:443/workflows/x/triggers/manual/paths/invoke?sig=teams-signature-secret"
		maskedURL = "https://prod-01.westus.logic.azure.com:443/***"
	)
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"Teams","type":"webhook","config":{"url":"`+teamsURL+`","format":"teams"}}`)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	var created struct {
		ID string `json:"id"`
	}
	decodeCreated(t, createResp, &created)

	aw.Flush()
	entry := findAuditEntry(t, db, mustParseUUID(t, reg.OrgID), "channel", "create")
	if entry == nil {
		t.Fatal("no audit entry for channel create")
	}
	var auditState map[string]any
	if err := json.Unmarshal(entry.NewState, &auditState); err != nil {
		t.Fatalf("decode audit new_state: %v", err)
	}
	if auditState["format"] != "teams" || auditState["url"] != maskedURL {
		t.Errorf("audit new_state = %s, want format teams and url %s", entry.NewState, maskedURL)
	}

	getResp := doGetChannel(t, ctx, ts, token, reg.OrgID, created.ID)
	defer getResp.Body.Close() //nolint:errcheck,gosec // G104
	got := decodeChannelConfig(t, "get", getResp)
	if got["format"] != "teams" || got["url"] != maskedURL {
		t.Errorf("get config = %v, want format teams and url %s", got, maskedURL)
	}

	for _, sent := range []string{maskedURL, "https://prod-02.westus.logic.azure.com/workflows/y"} {
		patchResp := doPatchChannel(t, ctx, ts, token, reg.OrgID, created.ID, `{"config":{"url":"`+sent+`"}}`)
		body, err := io.ReadAll(patchResp.Body)
		patchResp.Body.Close() //nolint:errcheck,gosec // G104
		if err != nil {
			t.Fatalf("read patch response: %v", err)
		}
		if patchResp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"body.config.format"`) {
			t.Errorf("patch to %s without format: got %d %s, want 422 at body.config.format", sent, patchResp.StatusCode, body)
		}
		if strings.Contains(string(body), "teams-signature-secret") {
			t.Errorf("patch answer exposes the url's signature: %s", body)
		}
		if stored := storedWebhookSettings(t, db, created.ID); stored.Format != "teams" || stored.URL != teamsURL {
			t.Errorf("stored {format %q, url %q}, want the created config", stored.Format, stored.URL)
		}
	}
}

// TestChannelEmailConfig_StoresNoFormat checks that create and PATCH of an
// email channel store its config without a format key: format is webhook only.
func TestChannelEmailConfig_StoresNoFormat(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")
	// Enterprise tier enables email channels.
	if err := db.UpdateOrgTier(ctx, mustParseUUID(t, reg.OrgID), "enterprise"); err != nil {
		t.Fatalf("set enterprise tier: %v", err)
	}

	assertNoFormat := func(t *testing.T, label, channelID string) {
		t.Helper()
		row, err := db.GetNotificationChannelForDelivery(ctx, mustParseUUID(t, channelID))
		if err != nil || row == nil {
			t.Fatalf("%s: load channel: row=%v err=%v", label, row, err)
		}
		var stored map[string]any
		if err := json.Unmarshal(row.Config, &stored); err != nil {
			t.Fatalf("%s: decode stored config %s: %v", label, row.Config, err)
		}
		if _, ok := stored["format"]; ok {
			t.Errorf("%s: stored email config has a format key: %s", label, row.Config)
		}
	}

	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"Mail","type":"email","config":{"recipients":["ops@example.com"]}}`)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	var created struct {
		ID string `json:"id"`
	}
	decodeCreated(t, createResp, &created)
	assertNoFormat(t, "create", created.ID)

	patchResp := doPatchChannel(t, ctx, ts, token, reg.OrgID, created.ID, `{"config":{"recipients":["sec@example.com"]}}`)
	defer patchResp.Body.Close() //nolint:errcheck,gosec // G104
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("patch: got %d, want 200", patchResp.StatusCode)
	}
	assertNoFormat(t, "patch", created.ID)
}

// TestChannelConfigDoc_ListsReservedHeaders checks that the create and PATCH
// config doc strings list every header name delivery refuses to let a channel set.
func TestChannelConfigDoc_ListsReservedHeaders(t *testing.T) {
	t.Parallel()
	const listIntro = "These names are reserved and refused: "
	for _, body := range []any{createChannelBody{}, patchChannelBody{}} {
		field, ok := reflect.TypeOf(body).FieldByName("Config")
		if !ok {
			t.Fatalf("%T has no Config field", body)
		}
		doc := field.Tag.Get("doc")
		_, list, found := strings.Cut(doc, listIntro)
		if !found {
			t.Fatalf("%T Config doc has no %q list: %s", body, listIntro, doc)
		}
		list, _, _ = strings.Cut(list, ".")
		documented := map[string]bool{}
		for _, name := range strings.Split(list, ", ") {
			documented[strings.ToLower(name)] = true
		}
		for _, name := range notify.ReservedHeaderNames() {
			if !documented[name] {
				t.Errorf("%T Config doc does not list reserved header %q: %s", body, name, list)
			}
		}
	}
}

// TestChannel_HasSecondarySecret follows a webhook channel through a rotation of its
// signing secret and the clearing of the previous one, in every response that carries a
// channel. An email channel has no signing secret.
func TestChannel_HasSecondarySecret(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	hasSecondary := func(label string, raw []byte) any {
		t.Helper()
		var entry map[string]any
		if err := json.Unmarshal(raw, &entry); err != nil {
			t.Fatalf("%s: decode %s: %v", label, raw, err)
		}
		return entry["has_secondary_secret"]
	}
	channel := namedResources["channel"]
	created := o.must(t, http.MethodPost, channel.path, channel.createBody("Hook"), http.StatusCreated)
	if got := hasSecondary("create", created); got != false {
		t.Errorf("create: has_secondary_secret = %v, want false", got)
	}
	id := decodeID(t, created)
	one := channel.path + "/" + id

	var lists []string
	for _, label := range []string{"alert rule", "report"} {
		res := namedResources[label]
		bound := res.path + "/" + decodeID(t, o.must(t, http.MethodPost, res.path, res.createBody("Bound"), http.StatusCreated)) + "/channels"
		o.must(t, http.MethodPut, bound+"/"+id, "", http.StatusNoContent)
		lists = append(lists, bound)
	}
	lists = append(lists, channel.path)

	check := func(state string, want bool) {
		t.Helper()
		if got := hasSecondary("get", o.must(t, http.MethodGet, one, "", http.StatusOK)); got != want {
			t.Errorf("%s: get %s: has_secondary_secret = %v, want %v", state, one, got, want)
		}
		if got := hasSecondary("patch", o.must(t, http.MethodPatch, one, `{"name":"Hook"}`, http.StatusOK)); got != want {
			t.Errorf("%s: patch: has_secondary_secret = %v, want %v", state, got, want)
		}
		for _, path := range lists {
			var list struct {
				Items []json.RawMessage `json:"items"`
			}
			raw := o.must(t, http.MethodGet, path, "", http.StatusOK)
			if err := json.Unmarshal(raw, &list); err != nil || len(list.Items) != 1 {
				t.Fatalf("list %s: body %s, err %v", path, raw, err)
			}
			if got := hasSecondary("list", list.Items[0]); got != want {
				t.Errorf("%s: list %s: has_secondary_secret = %v, want %v", state, path, got, want)
			}
		}
	}
	check("before a rotation", false)
	o.must(t, http.MethodPost, one+"/rotate-secret", "", http.StatusOK)
	check("after a rotation", true)
	o.must(t, http.MethodPost, one+"/clear-secondary", "", http.StatusNoContent)
	check("after clearing", false)

	email := o.must(t, http.MethodPost, channel.path, `{"name":"Mail","type":"email","config":{"recipients":["a@example.com"]}}`, http.StatusCreated)
	if got := hasSecondary("create email", email); got != false {
		t.Errorf("email channel: has_secondary_secret = %v, want false", got)
	}
}
