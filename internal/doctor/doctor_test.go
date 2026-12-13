// ABOUTME: Tests for the doctor check framework and individual health checks.
// ABOUTME: Unit tests for checks that don't need Postgres; integration tests for DB checks.
package doctor

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/securityheaders"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestRun_CollectsResults(t *testing.T) {
	t.Parallel()
	checks := []Check{
		&stubCheck{name: "pass-check", status: StatusPass, message: "ok"},
		&stubCheck{name: "fail-check", status: StatusFail, message: "broken"},
	}
	results := Run(context.Background(), checks)
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].Status != StatusPass {
		t.Errorf("results[0].Status = %q, want %q", results[0].Status, StatusPass)
	}
	if results[1].Status != StatusFail {
		t.Errorf("results[1].Status = %q, want %q", results[1].Status, StatusFail)
	}
}

func TestRun_ErrorOverridesStatus(t *testing.T) {
	t.Parallel()
	checks := []Check{
		&errorCheck{name: "error-check"},
	}
	results := Run(context.Background(), checks)
	if results[0].Status != StatusFail {
		t.Errorf("error check status = %q, want %q", results[0].Status, StatusFail)
	}
	if results[0].Error == "" {
		t.Error("error check should have error message")
	}
}

func TestHasFailures_TrueWhenFail(t *testing.T) {
	t.Parallel()
	results := []Result{
		{Status: StatusPass},
		{Status: StatusFail},
	}
	if !HasFailures(results) {
		t.Error("HasFailures should return true when a fail exists")
	}
}

func TestHasFailures_FalseWhenAllPass(t *testing.T) {
	t.Parallel()
	results := []Result{
		{Status: StatusPass},
		{Status: StatusWarn},
	}
	if HasFailures(results) {
		t.Error("HasFailures should return false when no fails")
	}
}

// ── JWT check ────────────────────────────────────────────────────────────────

func TestJWTCheck_Pass(t *testing.T) {
	t.Parallel()
	c := &JWTCheck{Secret: "this-is-at-least-32-bytes-long!!"}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

func TestJWTCheck_Fail_TooShort(t *testing.T) {
	t.Parallel()
	c := &JWTCheck{Secret: "short"}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("status = %q, want %q", status, StatusFail)
	}
}

// ── Disk check ───────────────────────────────────────────────────────────────

func TestDiskCheck_Pass(t *testing.T) {
	t.Parallel()
	c := &DiskCheck{}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

// ── SMTP check ───────────────────────────────────────────────────────────────

func TestSMTPCheck_NotConfigured_Pass(t *testing.T) {
	t.Parallel()
	c := &SMTPCheck{} // no host configured
	status, msg, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
	if msg == "" {
		t.Error("expected message about SMTP not configured")
	}
}

func TestSMTPCheck_Unreachable_Fail(t *testing.T) {
	t.Parallel()
	c := &SMTPCheck{Host: "192.0.2.1", Port: 25} // TEST-NET, unreachable
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("status = %q, want %q", status, StatusFail)
	}
}

// ── JWT check — previous secret ──────────────────────────────────────────────

func TestJWTCheck_PreviousSecretTooShort_Warn(t *testing.T) {
	t.Parallel()
	c := &JWTCheck{
		Secret:         "this-is-at-least-32-bytes-long!!",
		PreviousSecret: "short",
	}
	status, msg, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusWarn {
		t.Errorf("status = %q, want %q", status, StatusWarn)
	}
	if msg == "" {
		t.Error("expected message about previous key being too short")
	}
}

func TestJWTCheck_PreviousSecretAdequate_Pass(t *testing.T) {
	t.Parallel()
	c := &JWTCheck{
		Secret:         "this-is-at-least-32-bytes-long!!",
		PreviousSecret: "this-is-at-least-32-bytes-long!!",
	}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

func TestJWTCheck_PreviousSecretEmpty_Pass(t *testing.T) {
	t.Parallel()
	c := &JWTCheck{
		Secret:         "this-is-at-least-32-bytes-long!!",
		PreviousSecret: "",
	}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

// ── SecurityHeaders check ───────────────────────────────────────────────────

func TestSecurityHeadersCheck_Name(t *testing.T) {
	t.Parallel()
	c := &SecurityHeadersCheck{}
	if c.Name() != "security_headers" {
		t.Errorf("Name() = %q, want %q", c.Name(), "security_headers")
	}
}

func TestSecurityHeadersCheck_AllPresent_Pass(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, h := range securityheaders.All() {
			w.Header().Set(h.Name, h.Value)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	c := &SecurityHeadersCheck{ServerAddr: ts.URL}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

func TestSecurityHeadersCheck_MissingHeaders_Fail(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Set only one of the required headers.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	c := &SecurityHeadersCheck{ServerAddr: ts.URL}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("status = %q, want %q", status, StatusFail)
	}
}

func TestSecurityHeadersCheck_MissingCSP_Fail(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	c := &SecurityHeadersCheck{ServerAddr: ts.URL}
	status, msg, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("status = %q, want %q", status, StatusFail)
	}
	if !strings.Contains(msg, "Content-Security-Policy") {
		t.Errorf("message = %q, want it to name Content-Security-Policy", msg)
	}
}

func TestSecurityHeadersCheck_EmptyServerAddr_Pass(t *testing.T) {
	t.Parallel()
	c := &SecurityHeadersCheck{ServerAddr: ""}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

func TestSecurityHeadersCheck_Unreachable_Warn(t *testing.T) {
	t.Parallel()
	c := &SecurityHeadersCheck{ServerAddr: "http://192.0.2.1:1"} // TEST-NET, unreachable
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusWarn {
		t.Errorf("status = %q, want %q", status, StatusWarn)
	}
}

// ── SSRF protection check ───────────────────────────────────────────────────

func TestSSRFProtectionCheck_Name(t *testing.T) {
	t.Parallel()
	c := &SSRFProtectionCheck{}
	if c.Name() != "ssrf_protection" {
		t.Errorf("Name() = %q, want %q", c.Name(), "ssrf_protection")
	}
}

func TestSSRFProtectionCheck_Pass(t *testing.T) {
	t.Parallel()
	c := &SSRFProtectionCheck{}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

// ── CORS check ──────────────────────────────────────────────────────────────

func TestCORSCheck_Name(t *testing.T) {
	t.Parallel()
	c := &CORSCheck{}
	if c.Name() != "cors_configuration" {
		t.Errorf("Name() = %q, want %q", c.Name(), "cors_configuration")
	}
}

func TestCORSCheck_WildcardWithCookies_Warn(t *testing.T) {
	t.Parallel()
	c := &CORSCheck{AllowedOrigins: "*", CookieAuth: true}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusWarn {
		t.Errorf("status = %q, want %q", status, StatusWarn)
	}
}

func TestCORSCheck_SpecificOriginWithCookies_Pass(t *testing.T) {
	t.Parallel()
	c := &CORSCheck{AllowedOrigins: "https://example.com", CookieAuth: true}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

func TestCORSCheck_WildcardNoCookies_Pass(t *testing.T) {
	t.Parallel()
	c := &CORSCheck{AllowedOrigins: "*", CookieAuth: false}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("status = %q, want %q", status, StatusPass)
	}
}

// ── StandardChecks ──────────────────────────────────────────────────────────

func TestStandardChecks_ReturnsAllTwelveChecks(t *testing.T) {
	t.Parallel()
	checks := StandardChecks(StandardChecksConfig{
		DB:                    nil, // nil is fine — we just verify the slice length
		ExpectedSchemaVersion: 34,
		JWTSecret:             "test-secret",
	})
	if got := len(checks); got != 12 {
		t.Errorf("StandardChecks returned %d checks, want 12", got)
	}
}

// TestStandardChecks_DecodesEncryptionKeys covers the keys the encryption sentinel
// check decrypts with: valid hex keys are decoded, and an unset, invalid or
// all-zero key gives the zero key, which means none.
func TestStandardChecks_DecodesEncryptionKeys(t *testing.T) {
	t.Parallel()
	current, previous := [32]byte{0x01, 0x02}, [32]byte{0x03, 0x04}
	for _, tc := range []struct {
		name, currentHex, previousHex string
		wantCurrent, wantPrevious     [32]byte
	}{
		{"valid keys", hex.EncodeToString(current[:]), hex.EncodeToString(previous[:]), current, previous},
		{"unset", "", "", [32]byte{}, [32]byte{}},
		{"invalid", "~" + strings.Repeat("a", 63), "abcd", [32]byte{}, [32]byte{}},
		{"all zeros", strings.Repeat("0", 64), strings.Repeat("0", 64), [32]byte{}, [32]byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checks := StandardChecks(StandardChecksConfig{ //nolint:exhaustruct // test: only the keys
				SSOEncryptionKey:         tc.currentHex,
				SSOEncryptionKeyPrevious: tc.previousHex,
			})
			var sentinel *EncryptionSentinelCheck
			for _, c := range checks {
				if s, ok := c.(*EncryptionSentinelCheck); ok {
					sentinel = s
				}
			}
			if sentinel == nil {
				t.Fatal("StandardChecks has no encryption sentinel check")
			}
			if sentinel.Key != tc.wantCurrent || sentinel.PreviousKey != tc.wantPrevious {
				t.Errorf("keys = (%x, %x), want (%x, %x)", sentinel.Key, sentinel.PreviousKey, tc.wantCurrent, tc.wantPrevious)
			}
		})
	}
}

func TestStandardChecks_SMTPLocalhostTreatedAsUnconfigured(t *testing.T) {
	t.Parallel()
	checks := StandardChecks(StandardChecksConfig{
		SMTPHost: "localhost",
		// No SMTPUsername → treated as unconfigured.
	})
	// Find the SMTP check and verify it passes (skips).
	for _, c := range checks {
		if c.Name() == "smtp_connectivity" {
			status, _, err := c.Run(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if status != StatusPass {
				t.Errorf("SMTP check with localhost/no-user: status = %q, want %q", status, StatusPass)
			}
			return
		}
	}
	t.Fatal("smtp_connectivity check not found in StandardChecks")
}

// ── MigrationCheck dirty flag (integration) ─────────────────────────────────

func TestMigrationCheck_Dirty_ReturnsFail(t *testing.T) {
	t.Parallel()

	db := testutil.NewTestDB(t)
	pool := db.Pool()
	ctx := context.Background()

	// Read current schema version.
	var version int
	if err := pool.QueryRow(ctx, "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1").Scan(&version); err != nil {
		t.Fatalf("read schema version: %v", err)
	}

	// Set dirty flag.
	if _, err := pool.Exec(ctx, "UPDATE schema_migrations SET dirty = true WHERE version = $1", version); err != nil {
		t.Fatalf("set dirty flag: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "UPDATE schema_migrations SET dirty = false WHERE version = $1", version)
	})

	check := &MigrationCheck{DB: pool, ExpectedVersion: version}
	status, msg, err := check.Run(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("status = %q, want %q", status, StatusFail)
	}
	if msg == "" {
		t.Error("expected message mentioning dirty migration")
	}
}

// ── RLSCheck ─────────────────────────────────────────────────────────────────

func TestRLSCheck_Pass(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)

	// All org-scoped tables should have RLS enabled in the test DB.
	c := &RLSCheck{DB: db.Pool(), Tables: OrgScopedTables()}
	status, msg, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusPass {
		t.Errorf("RLS check: status = %q, want %q; message: %s", status, StatusPass, msg)
	}
}

func TestRLSCheck_NilDB(t *testing.T) {
	t.Parallel()
	c := &RLSCheck{DB: nil, Tables: []string{"test"}}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("RLS check nil DB: status = %q, want %q", status, StatusFail)
	}
}

func TestRLSCheck_NoTables(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	c := &RLSCheck{DB: db.Pool(), Tables: nil}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusWarn {
		t.Errorf("RLS check no tables: status = %q, want %q", status, StatusWarn)
	}
}

func TestRLSCheck_MissingTable_Fail(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	// Include a table that doesn't exist — should report as missing.
	c := &RLSCheck{DB: db.Pool(), Tables: []string{"nonexistent_table_xyz"}}
	status, msg, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("RLS check missing table: status = %q, want %q; message: %s", status, StatusFail, msg)
	}
}

// ── EncryptionSentinelCheck ──────────────────────────────────────────────────

func TestEncryptionSentinelCheck_NilDB(t *testing.T) {
	t.Parallel()
	c := &EncryptionSentinelCheck{DB: nil}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusFail {
		t.Errorf("EncryptionSentinel nil DB: status = %q, want %q", status, StatusFail)
	}
}

func TestEncryptionSentinelCheck_NoSentinel_Warn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	// Fresh DB has no encryption sentinel — should warn.
	c := &EncryptionSentinelCheck{DB: db.Pool(), Key: [32]byte{1}}
	status, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != StatusWarn {
		t.Errorf("EncryptionSentinel no sentinel: status = %q, want %q", status, StatusWarn)
	}
}

// TestEncryptionSentinelCheck_StoredSentinel checks the doctor against a sentinel
// written the way serve and worker write it at startup.
func TestEncryptionSentinelCheck_StoredSentinel(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	writtenWith := [32]byte{1}
	other := [32]byte{2}
	if err := db.AppStore.EnsureEncryptionSentinel(ctx, writtenWith, [32]byte{}); err != nil {
		t.Fatalf("EnsureEncryptionSentinel: %v", err)
	}

	cases := map[string]struct {
		key, previous [32]byte
		want          string
	}{
		"key it was written with":            {key: writtenWith, want: StatusPass},
		"written with the previous key":      {key: other, previous: writtenWith, want: StatusPass},
		"other key, no previous key":         {key: other, want: StatusFail},
		"other key and other previous key":   {key: other, previous: [32]byte{3}, want: StatusFail},
		"previous key only matches as first": {key: writtenWith, previous: other, want: StatusPass},
	}
	for name, tc := range cases {
		c := &EncryptionSentinelCheck{DB: db.Pool(), Key: tc.key, PreviousKey: tc.previous}
		status, msg, err := c.Run(ctx)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if status != tc.want {
			t.Errorf("%s: status = %q, want %q; message: %s", name, status, tc.want, msg)
		}
	}
}

// ── stub helpers ─────────────────────────────────────────────────────────────

type stubCheck struct {
	name    string
	status  string
	message string
}

func (s *stubCheck) Name() string { return s.name }
func (s *stubCheck) Run(_ context.Context) (string, string, error) {
	return s.status, s.message, nil
}

type errorCheck struct {
	name string
}

func (e *errorCheck) Name() string { return e.name }
func (e *errorCheck) Run(_ context.Context) (string, string, error) {
	return "", "", context.DeadlineExceeded
}
