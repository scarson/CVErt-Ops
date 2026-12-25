// ABOUTME: Integration tests for the POST /channels/{id}/test endpoint.
// ABOUTME: Verifies test notification responses, error handling, and auth requirements.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func doTestChannel(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, channelID string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/channels/"+channelID+"/test", nil)
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("test channel: %v", err)
	}
	return resp
}

func TestChannelTest_Webhook_Unreachable(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	// Create a webhook channel pointing to a host that won't respond.
	channelBody := `{"name":"bad-hook","type":"webhook","config":{"url":"https://unreachable.invalid/hook"}}`
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	if createResp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("create channel: got %d, body: %s", createResp.StatusCode, body)
	}
	var ch struct {
		ID string `json:"id"`
	}
	json.NewDecoder(createResp.Body).Decode(&ch) //nolint:errcheck,gosec

	// Test the channel — should return 502 with success=false when delivery fails.
	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusBadGateway {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("test channel: got %d, body: %s, want 502", resp.StatusCode, body)
	}

	var result struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&result) //nolint:errcheck,gosec
	if result.Success {
		t.Error("expected success=false for unreachable host")
	}
	if result.Error == "" {
		t.Error("expected non-empty error message")
	}
}

// TestChannelTest_Webhook_FailureLogsMaskedURL verifies that a channel test whose send
// fails before an answer logs the webhook URL only by scheme and host: the path of a
// Slack incoming-webhook URL is its credential. It replaces the process's default
// logger, so it does not run in parallel.
func TestChannelTest_Webhook_FailureLogsMaskedURL(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.TextLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	const secret = "xoxSecretToken"
	channelBody := `{"name":"secret-hook","type":"webhook","config":{"url":"https://hooks.invalid/services/T0000/B0000/` + secret + `"}}`
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	if createResp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("create channel: got %d, body: %s", createResp.StatusCode, body)
	}
	var ch struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&ch); err != nil {
		t.Fatalf("decode channel: %v", err)
	}

	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusBadGateway {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("test channel: got %d, body: %s, want 502", resp.StatusCode, body)
	}

	logged := logs.String()
	var warning string
	for line := range strings.SplitSeq(logged, "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, `msg="channel test webhook failed"`) {
			warning = line
		}
	}
	if !strings.Contains(warning, "channel_id="+ch.ID) || !strings.Contains(warning, "https://hooks.invalid/***") {
		t.Errorf("no warning of the failed test naming the channel and https://hooks.invalid/***; log:\n%s", logged)
	}
	if strings.Contains(logged, secret) || strings.Contains(logged, "/services/") {
		t.Errorf("log holds the webhook URL's path:\n%s", logged)
	}
}

// newPrivateDestServer starts a server whose webhook client allows the given
// private destinations, so a test can reach or be refused by a loopback receiver.
func newPrivateDestServer(t *testing.T, db *testutil.TestDB, hosts, cidrs, ports string) *httptest.Server {
	t.Helper()
	return newPrivateDestServerWithPreviousKey(t, db, hosts, cidrs, ports, "")
}

// newPrivateDestServerWithPreviousKey is newPrivateDestServer with
// SSO_ENCRYPTION_KEY_PREVIOUS set to previousKeyHex ("" for none).
func newPrivateDestServerWithPreviousKey(t *testing.T, db *testutil.TestDB, hosts, cidrs, ports, previousKeyHex string) *httptest.Server {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:                "regtestsecret",
		RegistrationMode:         "open",
		Argon2MaxConcurrent:      5,
		MFAPendingTokenTTL:       5 * time.Minute,
		WebhookPrivateHosts:      hosts,
		WebhookPrivateCIDRs:      cidrs,
		WebhookPrivatePorts:      ports,
		SSOEncryptionKey:         channelEncryptionKeyHex,
		SSOEncryptionKeyPrevious: previousKeyHex,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return ts
}

// testLoopbackChannel registers a webhook channel at the host name localhost, where a
// receiver answers with status, tests it, and returns the response status and body.
func testLoopbackChannel(t *testing.T, cidrs string, status int) (int, testChannelResult) {
	t.Helper()
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(receiver.Close)
	u, err := url.Parse(receiver.URL)
	if err != nil {
		t.Fatalf("parse receiver URL: %v", err)
	}

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "localhost", cidrs, u.Port())
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	channelBody := `{"name":"lan-hook","type":"webhook","config":{"url":"http://localhost:` + u.Port() + `/hook"}}`
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	if createResp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("create channel: got %d, body: %s", createResp.StatusCode, body)
	}
	var ch struct {
		ID string `json:"id"`
	}
	json.NewDecoder(createResp.Body).Decode(&ch) //nolint:errcheck,gosec

	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID)
	defer resp.Body.Close() //nolint:errcheck,gosec
	var result testChannelResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode test channel response: %v", err)
	}
	return resp.StatusCode, result
}

// TestChannelTest_Webhook_RefusedDestinationHidesAddress verifies that a refused
// dial does not return the resolved address, which would let an org admin map
// internal DNS by registering host names and testing them.
func TestChannelTest_Webhook_RefusedDestinationHidesAddress(t *testing.T) {
	t.Parallel()
	// localhost is listed, but its network is not, so the dial is refused with
	// "ip: 127.0.0.1 not found in allowlist".
	status, result := testLoopbackChannel(t, "10.0.0.0/8", http.StatusOK)
	if status != http.StatusBadGateway {
		t.Fatalf("test channel: got %d, want 502", status)
	}
	if result.Success {
		t.Fatal("expected success=false for a refused destination")
	}
	if result.Error != notify.ErrCauseWithheld.Error() {
		t.Errorf("error = %q, want %q", result.Error, notify.ErrCauseWithheld.Error())
	}
	if strings.Contains(result.Error, "127.0.0.1") {
		t.Errorf("error %q reveals the resolved address", result.Error)
	}
}

// TestChannelTest_Webhook_ReportsReceiverStatus verifies that a status from a
// receiver the request reached is still reported to the caller.
func TestChannelTest_Webhook_ReportsReceiverStatus(t *testing.T) {
	t.Parallel()
	status, result := testLoopbackChannel(t, "127.0.0.0/8", http.StatusInternalServerError)
	if status != http.StatusBadGateway {
		t.Fatalf("test channel: got %d, want 502", status)
	}
	if !strings.Contains(result.Error, "unexpected status 500") {
		t.Errorf("error = %q, want it to report the receiver's status 500", result.Error)
	}
}

// TestChannelTest_Webhook_StoredConfigRefused verifies that a stored webhook config the
// delivery parser refuses (here a custom header value that is not a string) fails the
// test without sending anything and without echoing stored values.
func TestChannelTest_Webhook_StoredConfigRefused(t *testing.T) {
	t.Parallel()
	var called atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	u, err := url.Parse(receiver.URL)
	if err != nil {
		t.Fatalf("parse receiver URL: %v", err)
	}

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", u.Port())
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	// Stored directly, bypassing API validation, as for a row written before it existed.
	config := `{"url":"` + receiver.URL + `/hook","custom_headers":{"Authorization":"Bearer tk_stored_secret","X-A":1}}`
	ch, _ := mustStoreChannel(t, db, ctx, mustParseUUID(t, reg.OrgID), "stored-hook", "webhook", json.RawMessage(config))

	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID.String())
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusBadGateway {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("test channel: got %d, body: %s, want 502", resp.StatusCode, body)
	}
	var result testChannelResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode test channel response: %v", err)
	}
	if result.Success {
		t.Error("expected success=false for refused stored config")
	}
	if !strings.Contains(result.Error, "parse webhook config") {
		t.Errorf("error = %q, want it to report the config parse failure", result.Error)
	}
	if strings.Contains(result.Error, "tk_stored_secret") || strings.Contains(result.Error, receiver.URL) {
		t.Errorf("error %q echoes a stored config value", result.Error)
	}
	if n := called.Load(); n != 0 {
		t.Errorf("receiver calls = %d, want 0", n)
	}
}

// TestChannelTest_Webhook_BodyFollowsFormat verifies that the test endpoint sends a
// Slack message to a channel whose format is slack, so a user can see it render, and
// the JSON test body to a channel whose format is json or not stored.
func TestChannelTest_Webhook_BodyFollowsFormat(t *testing.T) {
	t.Parallel()
	bodies := make(chan []byte, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- body
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	u, err := url.Parse(receiver.URL)
	if err != nil {
		t.Fatalf("parse receiver URL: %v", err)
	}

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", u.Port())
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	// sendTest stores a channel with the given format key directly, as delivery reads
	// it, tests it, and returns the body the receiver got.
	sendTest := func(t *testing.T, formatKey string) map[string]any {
		t.Helper()
		config := `{"url":"` + receiver.URL + `/hook"` + formatKey + `}`
		ch, _ := mustStoreChannel(t, db, ctx, mustParseUUID(t, reg.OrgID), "hook-"+t.Name(), "webhook", json.RawMessage(config))
		resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID.String())
		defer resp.Body.Close() //nolint:errcheck,gosec
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("test channel: got %d, body: %s, want 200", resp.StatusCode, body)
		}
		var got map[string]any
		if err := json.Unmarshal(<-bodies, &got); err != nil {
			t.Fatalf("decode receiver body: %v", err)
		}
		return got
	}

	t.Run("slack", func(t *testing.T) {
		got := sendTest(t, `,"format":"slack"`)
		if _, ok := got["test"]; ok {
			t.Errorf("slack body has a test key: %v", got)
		}
		if text, _ := got["text"].(string); text == "" {
			t.Errorf("slack body has no text: %v", got)
		}
		if blocks, _ := got["blocks"].([]any); len(blocks) == 0 {
			t.Errorf("slack body has no blocks: %v", got)
		}
	})
	for _, tc := range []struct{ name, formatKey string }{
		{"json", `,"format":"json"`},
		{"no format", ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sendTest(t, tc.formatKey)
			if got["test"] != true {
				t.Errorf("body = %v, want the JSON test body with \"test\":true", got)
			}
			if got["message"] != "Test notification from CVErt Ops" {
				t.Errorf("message = %v", got["message"])
			}
			if _, ok := got["blocks"]; ok {
				t.Errorf("JSON test body has blocks: %v", got)
			}
		})
	}
}

// TestChannelTest_Webhook_TeamsNote checks that a Teams channel is sent an Adaptive
// Card, and that a successful test comes with a note that the message may still not have
// appeared. A failed test, and a test of a Slack channel, have no note.
func TestChannelTest_Webhook_TeamsNote(t *testing.T) {
	t.Parallel()
	bodies := make(chan []byte, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- body
		if r.URL.Path == "/refuse" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(receiver.Close)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", receiverPort(t, receiver))
	orgID, token := signInAdmin(t, ctx, ts)

	const note = "Microsoft accepted the test message. Check that it appeared in Teams: a workflow that fails after accepting a request is not reported to CVErt Ops."
	for _, tc := range []struct {
		name, format, path string
		wantStatus         int
		want               map[string]any
	}{
		{"teams accepted", "teams", "/accept", http.StatusOK, map[string]any{"success": true, "note": note}},
		{"teams refused", "teams", "/refuse", http.StatusBadGateway, map[string]any{"success": false, "error": "webhook POST: unexpected status 400"}},
		{"slack accepted", "slack", "/accept", http.StatusOK, map[string]any{"success": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := `{"url":"` + receiver.URL + tc.path + `","format":"` + tc.format + `"}`
			ch, _ := mustStoreChannel(t, db, ctx, mustParseUUID(t, orgID), tc.name, "webhook", json.RawMessage(config))
			resp := doTestChannel(t, ctx, ts, token, orgID, ch.ID.String())
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			var got map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Fatalf("decode answer: %v", err)
			}
			delete(got, "$schema")
			if resp.StatusCode != tc.wantStatus || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("answer = %d %v, want %d %v", resp.StatusCode, got, tc.wantStatus, tc.want)
			}

			body := <-bodies
			if isCard := bytes.Contains(body, []byte(`"application/vnd.microsoft.card.adaptive"`)); isCard != (tc.format == "teams") {
				t.Errorf("request body is an Adaptive Card = %v for format %s: %s", isCard, tc.format, body)
			}
		})
	}
}

func TestChannelTest_Email(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	// Enable email channels via tier override.
	_, err := db.Pool().Exec(ctx,
		`UPDATE organizations SET tier_overrides = $1 WHERE id = $2`,
		`{"channels_email": true}`, reg.OrgID)
	if err != nil {
		t.Fatalf("set tier_overrides: %v", err)
	}

	// Create an email channel.
	channelBody := `{"name":"test-email","type":"email","config":{"recipients":["test@example.com"]}}`
	createResp := doCreateChannel(t, ctx, ts, token, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	if createResp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("create email channel: got %d, body: %s", createResp.StatusCode, body)
	}
	var ch struct {
		ID string `json:"id"`
	}
	json.NewDecoder(createResp.Body).Decode(&ch) //nolint:errcheck,gosec

	// Test the email channel — will fail because SMTP is not configured in tests,
	// should return 502 with success=false (not 500).
	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusBadGateway {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("test email channel: got %d, body: %s, want 502", resp.StatusCode, body)
	}

	var result struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&result) //nolint:errcheck,gosec
	// SMTP is not configured in tests, so delivery fails — verify the endpoint
	// reports failure gracefully rather than returning 500.
	if result.Success {
		t.Error("expected success=false when SMTP is not configured")
	}
	if result.Error == "" {
		t.Error("expected non-empty error message")
	}
}

func TestChannelTest_NotFound(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	fakeID := "00000000-0000-0000-0000-000000000001"
	resp := doTestChannel(t, ctx, ts, token, reg.OrgID, fakeID)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("test channel not found: got %d, want 404", resp.StatusCode)
	}
}

func TestChannelTest_RequiresAdmin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "owner@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "owner@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	ownerToken := cookieValue(loginResp, "access_token")

	// Create a channel as owner (owner >= admin).
	channelBody := `{"name":"test-hook","type":"webhook","config":{"url":"https://example.com/hook"}}`
	createResp := doCreateChannel(t, ctx, ts, ownerToken, reg.OrgID, channelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec
	var ch struct {
		ID string `json:"id"`
	}
	json.NewDecoder(createResp.Body).Decode(&ch) //nolint:errcheck,gosec

	// Create a viewer user.
	doRegister(t, ctx, ts, "viewer@example.com", "test-password-1234")
	viewerLoginResp := doLogin(t, ctx, ts, "viewer@example.com", "test-password-1234")
	defer viewerLoginResp.Body.Close() //nolint:errcheck,gosec
	viewerToken := cookieValue(viewerLoginResp, "access_token")

	// Invite viewer to the org as viewer role.
	inviteBody := `{"email":"viewer@example.com","role":"viewer"}`
	invReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+reg.OrgID+"/invitations", bytes.NewBufferString(inviteBody))
	invReq.Header.Set("Content-Type", "application/json")
	invReq.Header.Set("Cookie", "access_token="+ownerToken)
	invReq.Header.Set("X-Requested-By", "CVErt-Ops")
	invResp, _ := ts.Client().Do(invReq) //nolint:gosec,errcheck
	if invResp != nil {
		invResp.Body.Close() //nolint:errcheck,gosec
	}

	// Accept invitation as viewer.
	invitations, _ := db.ListOrgInvitations(ctx, mustParseUUID(t, reg.OrgID))
	if len(invitations) > 0 {
		acceptReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
			ts.URL+"/api/v1/auth/invitations/"+invitations[0].Token+"/accept", nil)
		acceptReq.Header.Set("Cookie", "access_token="+viewerToken)
		acceptReq.Header.Set("X-Requested-By", "CVErt-Ops")
		acceptResp, _ := ts.Client().Do(acceptReq) //nolint:gosec,errcheck
		if acceptResp != nil {
			acceptResp.Body.Close() //nolint:errcheck,gosec
		}
	}

	// Viewer tries to test the channel — should be 403.
	resp := doTestChannel(t, ctx, ts, viewerToken, reg.OrgID, ch.ID)
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer test channel: got %d, want 403", resp.StatusCode)
	}
}

// TestTestEmailChannel_WithholdsSMTPError checks that a failed test email does not tell
// an org admin the address of the operator's mail server or what its connection said, as
// the delivery log does not.
func TestTestEmailChannel_WithholdsSMTPError(t *testing.T) {
	t.Parallel()
	// Nothing listens on port 1, so the connection is refused. A port that a closed listener
	// had can belong to a parallel test's server.
	srv := &Server{cfg: &config.Config{SMTPHost: "127.0.0.1", SMTPPort: 1, SMTPFrom: "cvert@example.com"}}

	_, err := srv.testEmailChannel(t.Context(), json.RawMessage(`{"recipients":["ops@example.com"]}`))
	if !errors.Is(err, notify.ErrCauseWithheld) || err.Error() != notify.ErrCauseWithheld.Error() {
		t.Errorf("testEmailChannel = %v, want %v", err, notify.ErrCauseWithheld)
	}
}

// TestChannelTest_EmailRecipients checks what an org admin reads when the mail server does
// not take the test message for every recipient: at once, and nothing the server said.
func TestChannelTest_EmailRecipients(t *testing.T) {
	t.Parallel()
	const recipients = `["ana@example.com","Left <left@example.com>","full@example.com"]`
	refuse := func(replies map[string]string) func(string, int) string {
		return func(address string, _ int) string { return replies[address] }
	}
	for _, tc := range []struct {
		name         string
		script       testutil.SMTPScript
		wantStatus   int
		want         testChannelResult
		wantReceived map[string]int
	}{
		{
			name:         "everybody reached, then the connection fails",
			script:       testutil.SMTPScript{AfterMessage: testutil.HangUp},
			wantStatus:   http.StatusOK,
			want:         testChannelResult{Success: true},
			wantReceived: map[string]int{"ana@example.com": 1, "left@example.com": 1, "full@example.com": 1},
		},
		{
			name: "somebody reached",
			script: testutil.SMTPScript{Rcpt: refuse(map[string]string{
				"left@example.com": "550 5.1.1 mx7.internal.example: no such user",
				"full@example.com": "452 4.2.2 mx7.internal.example: mailbox full",
			})},
			wantStatus: http.StatusOK,
			want: testChannelResult{Success: true, Note: "The test message was sent, but the mail server refused 1 of 3 recipients: left@example.com; " +
				"the message has not reached 1 of 3 recipients: full@example.com; the other recipient has the message."},
			wantReceived: map[string]int{"ana@example.com": 1},
		},
		{
			name: "nobody reached",
			script: testutil.SMTPScript{Rcpt: refuse(map[string]string{
				"ana@example.com":  "550 5.1.1 mx7.internal.example: no such user",
				"left@example.com": "550 5.1.1 mx7.internal.example: no such user",
				"full@example.com": "550 5.1.1 mx7.internal.example: no such user",
			})},
			wantStatus:   http.StatusBadGateway,
			want:         testChannelResult{Error: "the mail server refused 3 of 3 recipients: ana@example.com, left@example.com, full@example.com"},
			wantReceived: map[string]int{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := t.Context()
			srv, ts := newRegisterServer(t, db, "open")
			reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
			loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
			defer loginResp.Body.Close() //nolint:errcheck,gosec
			token := cookieValue(loginResp, "access_token")
			if _, err := db.DB().ExecContext(ctx, `UPDATE organizations SET tier_overrides = '{"channels_email": true}' WHERE id = $1`, reg.OrgID); err != nil {
				t.Fatal(err)
			}
			created := doCreateChannel(t, ctx, ts, token, reg.OrgID, `{"name":"mail","type":"email","config":{"recipients":`+recipients+`}}`)
			defer created.Body.Close() //nolint:errcheck,gosec
			var ch struct{ ID string }
			if err := json.NewDecoder(created.Body).Decode(&ch); err != nil || ch.ID == "" {
				t.Fatalf("create channel: %d, %v", created.StatusCode, err)
			}

			smtp := testutil.NewScriptedSMTP(t, tc.script)
			srv.cfg.SMTPHost, srv.cfg.SMTPPort, srv.cfg.SMTPFrom = smtp.Host, smtp.Port, "cvert@example.com"
			resp := doTestChannel(t, ctx, ts, token, reg.OrgID, ch.ID)
			defer resp.Body.Close() //nolint:errcheck,gosec
			var got testChannelResult
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.wantStatus || got != tc.want {
				t.Errorf("test = %d %+v, want %d %+v", resp.StatusCode, got, tc.wantStatus, tc.want)
			}
			if received := smtp.Received(); !maps.Equal(received, tc.wantReceived) {
				t.Errorf("messages received = %v, want %v", received, tc.wantReceived)
			}
		})
	}
}

// TestTestWebhookChannel_WithholdsDatabaseError checks that a failure to load the channel
// is not described to the caller.
func TestTestWebhookChannel_WithholdsDatabaseError(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, _ := newRegisterServer(t, db, "open")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := srv.testWebhookChannel(ctx, uuid.New(), uuid.New())
	if !errors.Is(err, notify.ErrCauseWithheld) || err.Error() != notify.ErrCauseWithheld.Error() {
		t.Errorf("testWebhookChannel = %v, want %v", err, notify.ErrCauseWithheld)
	}
}
