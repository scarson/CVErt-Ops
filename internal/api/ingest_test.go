// ABOUTME: Tests for the inbound webhook endpoint (POST /api/v1/orgs/{org_id}/ingest).
// ABOUTME: Covers CVE ID validation, reserved names, patch limits, rate accounting, and merge integration.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newIngestTestServer creates a Server + httptest.Server for ingest handler tests.
// Registers a user, logs in, and returns the access token and org ID.
func newIngestTestServer(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server, string, string) {
	t.Helper()
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Register and login.
	reg := doRegister(t, ctx, ts, "ingest-user@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "ingest-user@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	return nil, ts, token, reg.OrgID
}

func doIngest(t *testing.T, ctx context.Context, ts *httptest.Server, token, orgID, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/orgs/"+orgID+"/ingest",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+token)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704: test framework URL
	if err != nil {
		t.Fatalf("ingest request: %v", err)
	}
	return resp
}

func TestIngestHandler_AcceptsValidPatches(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"my-scanner","patches":[
		{"cve_id":"CVE-2026-0001","description":"Test vulnerability"}
	]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("want 202, got %d", resp.StatusCode)
	}

	var result ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.Accepted != 1 {
		t.Errorf("accepted: want 1, got %d", result.Accepted)
	}
	if result.Rejected != 0 {
		t.Errorf("rejected: want 0, got %d", result.Rejected)
	}
}

func TestIngestHandler_RejectsReservedSourceName(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"nvd","patches":[{"cve_id":"CVE-2026-0001"}]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d", resp.StatusCode)
	}
}

func TestIngestHandler_PartialFailure(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"scanner","patches":[
		{"cve_id":"CVE-2026-0001","description":"Valid"},
		{"cve_id":"INVALID","description":"Bad ID"}
	]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("want 202 (partial), got %d", resp.StatusCode)
	}

	var result ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.Accepted != 1 {
		t.Errorf("accepted: want 1, got %d", result.Accepted)
	}
	if result.Rejected != 1 {
		t.Errorf("rejected: want 1, got %d", result.Rejected)
	}
	if len(result.Errors) != 1 {
		t.Fatalf("errors: want 1, got %d", len(result.Errors))
	}
	if result.Errors[0].Index != 1 {
		t.Errorf("error index: want 1, got %d", result.Errors[0].Index)
	}
}

func TestIngestHandler_AllPatchesInvalid(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"scanner","patches":[
		{"cve_id":"INVALID-1"},
		{"cve_id":"ALSO-INVALID"}
	]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("want 400 (all rejected), got %d", resp.StatusCode)
	}

	var result ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.Accepted != 0 {
		t.Errorf("accepted: want 0, got %d", result.Accepted)
	}
	if result.Rejected != 2 {
		t.Errorf("rejected: want 2, got %d", result.Rejected)
	}
}

func TestIngestHandler_ExceedsPatchLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	// Build a request with 101 patches.
	var patches []string
	for i := 0; i <= maxIngestPatches; i++ {
		patches = append(patches, fmt.Sprintf(`{"cve_id":"CVE-2026-%04d"}`, i+1000))
	}
	body := fmt.Sprintf(`{"source_name":"scanner","patches":[%s]}`, strings.Join(patches, ","))

	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d", resp.StatusCode)
	}
}

func TestIngestHandler_CVEIDValidation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	tests := []struct {
		cveID string
		valid bool
	}{
		{"CVE-2026-1234", true},
		{"CVE-2026-12345", true},
		{"CVE-1999-0001", true},
		{"CVE-2026-123", false},  // too few digits in sequence
		{"cve-2026-1234", false}, // lowercase
		{"CVE-2026", false},      // no sequence
		{"GHSA-1234-abcd", false},
		{"", false},
	}

	for _, tc := range tests {
		body := fmt.Sprintf(`{"source_name":"scanner","patches":[{"cve_id":%q}]}`, tc.cveID)
		resp := doIngest(t, ctx, ts, token, orgID, body)

		var result ingestResponse
		_ = json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close() //nolint:errcheck,gosec

		if tc.valid && result.Accepted != 1 {
			t.Errorf("CVE ID %q: expected accepted, got rejected", tc.cveID)
		}
		if !tc.valid && result.Rejected != 1 {
			t.Errorf("CVE ID %q: expected rejected, got accepted", tc.cveID)
		}
	}
}

func TestIngestHandler_EmptySourceName(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"","patches":[{"cve_id":"CVE-2026-1234"}]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d", resp.StatusCode)
	}
}

// TestIngestHandler_SourceNameWithNullCharacter verifies that a source_name
// holding U+0000, which Postgres text rejects, fails validation instead of
// failing every patch's merge.
func TestIngestHandler_SourceNameWithNullCharacter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	escapedNUL := string(rune(0x5c)) + "u0000" // built without a backslash literal
	body := `{"source_name":"scanner` + escapedNUL + `","patches":[{"cve_id":"CVE-2026-1234"}]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d", resp.StatusCode)
	}
}

// TestIngestHandler_TextTooLongToIndex verifies that a pushed record gets the merge's
// length bounds: a severity over its bound is left out and the rest is stored, a CVE ID
// over its bound is refused, and so is a source_name, which every record would share.
// The test replaces the default logger, so it does not run in parallel.
func TestIngestHandler_TextTooLongToIndex(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	const severityCVE = "CVE-2026-1301"
	longID := "CVE-2026-" + testutil.RandomText(t, 4096, '0', 10)
	body := fmt.Sprintf(`{"source_name":%q,"patches":[
		{"cve_id":%q,"severity":%q,"description":"kept"},
		{"cve_id":%q},
		{"cve_id":"CVE-2026-1302","severity":"HIGH"}]}`,
		strings.Repeat("s", 256), severityCVE, testutil.RandomText(t, 4096, 'a', 26), longID)
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec
	var result ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted || result.Accepted != 2 || result.Rejected != 1 {
		t.Fatalf("status %d, accepted %d, rejected %d; want 202, 2, 1", resp.StatusCode, result.Accepted, result.Rejected)
	}
	if e := result.Errors[0]; e.Index != 1 || e.CVEID != longID || e.Error != "cve_id is too long" {
		t.Errorf("error for index %d: %q, want index 1: cve_id is too long", e.Index, e.Error)
	}
	cve, err := db.GetCVE(ctx, severityCVE)
	if err != nil || cve == nil {
		t.Fatalf("GetCVE: %v, %v", cve, err)
	}
	if cve.Severity.Valid || cve.DescriptionPrimary.String != "kept" {
		t.Errorf("severity %v, description %q; want no severity and the description", cve.Severity.Valid, cve.DescriptionPrimary.String)
	}
	if n := len(logs.JSONRecords(t, "msg", "merge: severity too long to index, left out")); n != 1 {
		t.Errorf("logged %d severity warnings, want 1", n)
	}
	if n := len(logs.JSONRecords(t, "level", "ERROR")); n != 0 {
		t.Errorf("logged %d errors, want none: %s", n, logs.String())
	}

	tooLong := fmt.Sprintf(`{"source_name":%q,"patches":[{"cve_id":"CVE-2026-1303"}]}`, strings.Repeat("s", 257))
	refused := doIngest(t, ctx, ts, token, orgID, tooLong)
	defer refused.Body.Close() //nolint:errcheck,gosec
	if refused.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("source_name of 257 bytes: status %d, want 422", refused.StatusCode)
	}
}

func TestIngestHandler_EmptyPatchesArray(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"scanner","patches":[]}`
	resp := doIngest(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d", resp.StatusCode)
	}
}

func TestIngestHandler_RateLimitCountsAsNRequests(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Create a server with very low rate limit config for testing.
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; G101 false positive on test config
		JWTSecret:           "ingest-test-secret",
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// Freeze the per-org limiter's clock so no tokens refill while the test
	// runs; under load the requests below can take seconds, and the free tier
	// refills one token per second.
	frozen := time.Now()
	srv.orgRL.Stop()
	srv.orgRL = newOrgRateLimiter(func() time.Time { return frozen }, time.Hour)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	reg := doRegister(t, ctx, ts, "ratelimit@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "ratelimit@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	token := cookieValue(loginResp, "access_token")

	// The free tier allows 60/min with a burst of 10. Six single-patch
	// requests leave 4 tokens.
	for i := 0; i < 6; i++ {
		body := `{"source_name":"scanner","patches":[{"cve_id":"CVE-2026-1234"}]}`
		resp := doIngest(t, ctx, ts, token, reg.OrgID, body)
		resp.Body.Close() //nolint:errcheck,gosec
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("single-patch request %d: want 202, got %d", i+1, resp.StatusCode)
		}
	}

	// A 5-patch request needs 5 tokens: the middleware takes 1 and the
	// handler 4 more, but only 3 remain after the middleware's. Counting the
	// request as one unit would let it through.
	var patches []string
	for i := 0; i < 5; i++ {
		patches = append(patches, fmt.Sprintf(`{"cve_id":"CVE-2026-%04d"}`, i+2000))
	}
	body := fmt.Sprintf(`{"source_name":"scanner","patches":[%s]}`, strings.Join(patches, ","))
	resp := doIngest(t, ctx, ts, token, reg.OrgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("want 429 (rate limited), got %d", resp.StatusCode)
	}
}

func TestIngestHandler_ViewerDenied(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, token, orgID := newIngestTestServer(t, db)

	// Invite a viewer.
	viewerToken := inviteAndLogin(t, ctx, db, ts, token, orgID, "viewer@example.com", "viewer")

	body := `{"source_name":"scanner","patches":[{"cve_id":"CVE-2026-1234"}]}`
	resp := doIngest(t, ctx, ts, viewerToken, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403 (viewer denied), got %d", resp.StatusCode)
	}
}

func TestIngestHandler_Unauthenticated(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, _, orgID := newIngestTestServer(t, db)

	// Request with no auth.
	body := `{"source_name":"scanner","patches":[{"cve_id":"CVE-2026-1234"}]}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/orgs/"+orgID+"/ingest",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704: test framework URL
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", resp.StatusCode)
	}
}

func TestCrossOrg_IngestAccess(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Alice owns org A.
	aliceReg := doRegister(t, ctx, ts, "alice-ingest@example.com", "test-password-1234")

	// Bob owns org B, tries to ingest to Alice's org.
	doRegister(t, ctx, ts, "bob-ingest@example.com", "test-password-1234")
	bobLoginResp := doLogin(t, ctx, ts, "bob-ingest@example.com", "test-password-1234")
	defer bobLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	bobToken := cookieValue(bobLoginResp, "access_token")

	body := `{"source_name":"custom","patches":[{"cve_id":"CVE-2025-9999","status":"published"}]}`
	resp := doIngest(t, ctx, ts, bobToken, aliceReg.OrgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-org ingest: got %d, want 403", resp.StatusCode)
	}
}

// TestIngestHandler_DataThatCannotBeStored verifies that a patch refused for its own data
// is answered as such and logged as a warning, and that the ones before and after it are stored. A trigger
// refuses the second patch as PostgreSQL does a value over one of its limits.
// The test replaces the default logger, so it does not run in parallel.
func TestIngestHandler_DataThatCannotBeStored(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	if _, err := db.DB().ExecContext(t.Context(), `
		CREATE FUNCTION refuse_cve() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'value too long' USING ERRCODE = '54000'; END $$;
		CREATE TRIGGER refuse_cve BEFORE INSERT ON cves FOR EACH ROW WHEN (NEW.cve_id = 'CVE-2026-1401') EXECUTE FUNCTION refuse_cve()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	_, ts, token, orgID := newIngestTestServer(t, db)

	body := `{"source_name":"scanner","patches":[
		{"cve_id":"CVE-2026-1400"},
		{"cve_id":"CVE-2026-1401"},
		{"cve_id":"CVE-2026-1402"}]}`
	resp := doIngest(t, t.Context(), ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec
	var result ingestResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted || result.Accepted != 2 || result.Rejected != 1 || len(result.Errors) != 1 {
		t.Fatalf("status %d, accepted %d, errors %+v; want 202, 2 and one error", resp.StatusCode, result.Accepted, result.Errors)
	}
	if e := result.Errors[0]; e.Index != 1 || e.Error != "the patch holds data that cannot be stored" {
		t.Errorf("error for index %d: %q", e.Index, e.Error)
	}
	var stored string
	if err := db.DB().QueryRowContext(t.Context(), "SELECT string_agg(cve_id, ' ' ORDER BY cve_id) FROM cves").Scan(&stored); err != nil || stored != "CVE-2026-1400 CVE-2026-1402" {
		t.Errorf("stored %q, error %v; want the patches before and after the refused one", stored, err)
	}
	warnings := logs.JSONRecords(t, "msg", "ingest: patch refused for its data")
	if len(warnings) != 1 || warnings[0]["level"] != "WARN" || warnings[0]["cve_id"] != "CVE-2026-1401" {
		t.Errorf("warnings %v, want one for CVE-2026-1401", warnings)
	}
	if n := len(logs.JSONRecords(t, "level", "ERROR")); n != 0 {
		t.Errorf("logged %d errors, want none: %s", n, logs)
	}
}
