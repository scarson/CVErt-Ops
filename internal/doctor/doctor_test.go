// ABOUTME: Tests for the doctor check framework and individual health checks.
// ABOUTME: Unit tests for checks that don't need Postgres; integration tests for DB checks.
package doctor

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/securityheaders"
	"github.com/scarson/cvert-ops/internal/store"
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

// writeAlive answers with a body, as the server's /healthz does. The check sends through
// http.DefaultTransport, where a parallel test's httptest.Server.Close can fail a request
// whose answer has no body (testutil.NewOwnTransport).
func writeAlive(w http.ResponseWriter) {
	_, _ = io.WriteString(w, `{"status":"alive"}`)
}

func TestSecurityHeadersCheck_AllPresent_Pass(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, h := range securityheaders.All() {
			w.Header().Set(h.Name, h.Value)
		}
		writeAlive(w)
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
		writeAlive(w)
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
		writeAlive(w)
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
	status, msg := runStandardCheck(t, StandardChecksConfig{}, "ssrf_protection")
	if status != StatusPass {
		t.Errorf("status = %q, want %q; message: %s", status, StatusPass, msg)
	}
	if !strings.Contains(msg, "169.254.169.254") || !strings.Contains(msg, "127.0.0.1") {
		t.Errorf("message = %q, want it to name the refused addresses", msg)
	}
}

// roundTripFunc is a transport that answers without a network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestSSRFProtectionCheck_UnguardedClient_Fail gives the check clients that do not refuse
// private addresses: one that gets an answer, and one whose connection fails for a
// reason other than the guard.
func TestSSRFProtectionCheck_UnguardedClient_Fail(t *testing.T) {
	t.Parallel()
	for name, transport := range map[string]roundTripFunc{
		"answered": func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
		},
		"unreachable": func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		},
	} {
		c := &SSRFProtectionCheck{Client: &http.Client{Transport: transport}}
		status, msg, err := c.Run(t.Context())
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if status != StatusFail {
			t.Errorf("%s: status = %q, want %q; message: %s", name, status, StatusFail, msg)
		}
	}
}

// TestSSRFProtectionCheck_SkipsAllowedDestinations covers an operator who allows webhooks
// to one of the probed addresses: the check must not send a request there.
func TestSSRFProtectionCheck_SkipsAllowedDestinations(t *testing.T) {
	t.Parallel()
	private, err := notify.ParsePrivateDestinations("127.0.0.1", "127.0.0.0/8", "")
	if err != nil {
		t.Fatalf("parse private destinations: %v", err)
	}
	status, msg := runStandardCheck(t, StandardChecksConfig{PrivateDestinations: private}, "ssrf_protection")
	if status != StatusPass {
		t.Errorf("status = %q, want %q; message: %s", status, StatusPass, msg)
	}
	if strings.Contains(msg, "127.0.0.1") {
		t.Errorf("message = %q, want no claim about the allowed 127.0.0.1", msg)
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

// TestStandardChecks_SMTPHost checks that only an instance without a mail server skips the
// SMTP check: a mail server on the same host is dialed like any other.
func TestStandardChecks_SMTPHost(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"":          "SMTP not configured — skipped",
		"localhost": "SMTP dial localhost:1 failed",
	} {
		checks := StandardChecks(StandardChecksConfig{SMTPHost: host, SMTPPort: 1})
		i := slices.IndexFunc(checks, func(c Check) bool { return c.Name() == "smtp_connectivity" })
		if i < 0 {
			t.Fatal("smtp_connectivity check not found in StandardChecks")
		}
		_, message, err := checks[i].Run(context.Background())
		if err != nil || !strings.Contains(message, want) {
			t.Errorf("SMTP check with host %q = %q, %v, want %q", host, message, err, want)
		}
	}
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

// runStandardCheck runs the check called name as StandardChecks builds it from cfg.
func runStandardCheck(t *testing.T, cfg StandardChecksConfig, name string) (status, message string) {
	t.Helper()
	for _, c := range StandardChecks(cfg) {
		if c.Name() == name {
			status, message, err := c.Run(t.Context())
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			return status, message
		}
	}
	t.Fatalf("StandardChecks has no %s check", name)
	return "", ""
}

// mustExec runs a statement as the migration role, which owns the tables.
func mustExec(t *testing.T, db *testutil.TestDB, sql string) {
	t.Helper()
	if _, err := db.Pool().Exec(t.Context(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func TestRLSCheck_Pass(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)

	// The doctor connects as the app role, so the check must work with its privileges.
	status, msg := runStandardCheck(t, StandardChecksConfig{DB: db.AppStore.Pool()}, "rls_enforcement")
	if status != StatusPass {
		t.Errorf("RLS check: status = %q, want %q; message: %s", status, StatusPass, msg)
	}
}

// TestRLSCheck_ReportsEveryUnprotectedTable turns protection off, then only FORCE, on
// each table that the migrations protect.
func TestRLSCheck_ReportsEveryUnprotectedTable(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	rows, err := db.Pool().Query(t.Context(), `
		SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relrowsecurity ORDER BY c.relname`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("collect tables: %v", err)
	}
	for _, table := range []string{"mfa_requirements", "scim_configs", "scim_groups", "scim_group_members", "org_members"} {
		if !slices.Contains(tables, table) {
			t.Errorf("%s has no RLS in the migrated schema", table)
		}
	}

	for _, table := range tables {
		for off, on := range map[string]string{
			"DISABLE ROW LEVEL SECURITY":  "ENABLE ROW LEVEL SECURITY",
			"NO FORCE ROW LEVEL SECURITY": "FORCE ROW LEVEL SECURITY",
		} {
			mustExec(t, db, "ALTER TABLE "+table+" "+off)
			status, msg := runStandardCheck(t, StandardChecksConfig{DB: db.Pool()}, "rls_enforcement")
			if status != StatusFail || !strings.Contains(msg, table) {
				t.Errorf("%s with %s: status = %q, message = %q, want a failure naming the table", table, off, status, msg)
			}
			mustExec(t, db, "ALTER TABLE "+table+" "+on)
		}
	}
}

// TestRLSCheck_FindsTablesByShape adds tables no list names.
func TestRLSCheck_FindsTablesByShape(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		create string
		want   string
	}{
		"org_id column":              {"CREATE TABLE widgets (id uuid PRIMARY KEY, org_id uuid NOT NULL)", StatusFail},
		"partitioned":                {"CREATE TABLE widgets (org_id uuid NOT NULL, at date NOT NULL) PARTITION BY RANGE (at)", StatusFail},
		"organization reference":     {"CREATE TABLE widgets (tenant uuid REFERENCES organizations (id))", StatusFail},
		"child without org_id":       {"CREATE TABLE widgets (watchlist_id uuid REFERENCES watchlists (id))", StatusFail},
		"unrelated to organizations": {"CREATE TABLE widgets (id uuid PRIMARY KEY)", StatusPass},
		"view":                       {"CREATE VIEW widgets AS SELECT name FROM watchlists", StatusFail},
		"view of a view":             {"CREATE VIEW inner_view WITH (security_invoker = on) AS SELECT name FROM watchlists; CREATE VIEW widgets AS SELECT name FROM inner_view", StatusFail},
		"view that obeys policies":   {"CREATE VIEW widgets WITH (security_invoker = on) AS SELECT name FROM watchlists", StatusPass},
		"materialized view":          {"CREATE MATERIALIZED VIEW widgets AS SELECT name FROM watchlists", StatusFail},
		"view of global data":        {"CREATE VIEW widgets AS SELECT cve_id FROM cves", StatusPass},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			mustExec(t, db, tc.create)
			status, msg := runStandardCheck(t, StandardChecksConfig{DB: db.Pool()}, "rls_enforcement")
			if status != tc.want || strings.Contains(msg, "widgets") != (tc.want == StatusFail) {
				t.Errorf("status = %q, message = %q, want %q", status, msg, tc.want)
			}
		})
	}
}

// TestRLSCheck_ExceptionsExist keeps the exception list free of tables that are gone or
// have row-level security after all.
func TestRLSCheck_ExceptionsExist(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	for table := range rlsExceptions {
		var enabled bool
		err := db.Pool().QueryRow(t.Context(),
			"SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass($1)", "public."+table).Scan(&enabled)
		if err != nil {
			t.Errorf("exception %s: %v", table, err)
		}
		if enabled {
			t.Errorf("exception %s has row-level security: remove it from the list", table)
		}
	}
}

func TestRLSCheck_NilDB(t *testing.T) {
	t.Parallel()
	c := &RLSCheck{DB: nil}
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
	mustExec(t, db, "DROP SCHEMA public CASCADE")
	status, msg := runStandardCheck(t, StandardChecksConfig{DB: db.Pool()}, "rls_enforcement")
	if status != StatusWarn {
		t.Errorf("RLS check no tables: status = %q, want %q; message: %s", status, StatusWarn, msg)
	}
}

// ── FeedCheck ────────────────────────────────────────────────────────────────

// setFeedState records a feed whose last successful run ended age ago; a zero age
// means it was attempted and never succeeded.
func setFeedState(t *testing.T, db *testutil.TestDB, feedName string, age time.Duration, failures int32) {
	t.Helper()
	attempt := time.Now()
	var success *time.Time
	if age > 0 {
		at := attempt.Add(-age)
		success = &at
	}
	if err := db.UpsertFeedSyncState(t.Context(), store.FeedSyncState{ //nolint:exhaustruct // test: only the state the check reads
		FeedName:            feedName,
		LastSuccessAt:       success,
		LastAttemptAt:       &attempt,
		ConsecutiveFailures: failures,
	}); err != nil {
		t.Fatalf("set state of %s: %v", feedName, err)
	}
}

func TestFeedCheck_NoFeedHasRun_Warn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	status, msg := runStandardCheck(t, StandardChecksConfig{DB: db.AppStore.Pool()}, "feed_schedule")
	if status != StatusWarn {
		t.Errorf("status = %q, want %q; message: %s", status, StatusWarn, msg)
	}
	for _, name := range ingest.KnownFeeds {
		if !strings.Contains(msg, name) {
			t.Errorf("message %q does not name %s", msg, name)
		}
	}
}

// TestFeedCheck_SchedulerOff covers FEED_SCHEDULER_ENABLED=false, for example on an
// installation that only bulk-imports: no feed is late, but a failing one is reported.
func TestFeedCheck_SchedulerOff(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	cfg := StandardChecksConfig{DB: db.AppStore.Pool(), FeedSchedulerOff: true}
	status, msg := runStandardCheck(t, cfg, "feed_schedule")
	if status != StatusPass || !strings.Contains(msg, "FEED_SCHEDULER_ENABLED") {
		t.Errorf("status = %q, message = %q, want a pass that names FEED_SCHEDULER_ENABLED", status, msg)
	}
	setFeedState(t, db, "msrc", time.Hour, 10)
	if status, msg = runStandardCheck(t, cfg, "feed_schedule"); status != StatusWarn || !strings.Contains(msg, "msrc") {
		t.Errorf("with a failing feed: status = %q, message = %q, want a warning naming it", status, msg)
	}
}

// TestFeedCheck_JudgesEachFeedByItsSchedule starts from feeds that all succeeded an hour
// ago and changes one.
func TestFeedCheck_JudgesEachFeedByItsSchedule(t *testing.T) {
	t.Parallel()
	generic := []ingest.FeedScheduleEntry{{FeedName: "acme-psirt", Queue: "feed_ingest", Interval: 48 * time.Hour}}
	for name, tc := range map[string]struct {
		change func(t *testing.T, db *testutil.TestDB)
		status string
		names  string // the feed the message names; empty for none
	}{
		"all recent": {func(*testing.T, *testutil.TestDB) {}, StatusPass, ""},
		"month old": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "kev", 30*24*time.Hour, 0)
		}, StatusWarn, "kev"},
		"ten hours old, two-hour schedule": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "nvd", 10*time.Hour, 0)
		}, StatusWarn, "nvd"},
		"ten hours old, daily schedule": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "mitre", 10*time.Hour, 0)
		}, StatusPass, ""},
		"three days old, configured feed with a two-day schedule": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "acme-psirt", 72*time.Hour, 0)
		}, StatusPass, ""},
		"month old configured feed": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "acme-psirt", 30*24*time.Hour, 0)
		}, StatusWarn, "acme-psirt"},
		"never succeeded": {func(t *testing.T, db *testutil.TestDB) {
			mustExec(t, db, "DELETE FROM feed_sync_state WHERE feed_name = 'osv'")
			setFeedState(t, db, "osv", 0, 1)
		}, StatusWarn, "osv"},
		"month old and paused": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "ghsa", 30*24*time.Hour, 0)
			if _, err := db.PauseFeed(t.Context(), "ghsa"); err != nil {
				t.Fatalf("pause: %v", err)
			}
		}, StatusPass, "ghsa"},
		"five failures in a row": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "msrc", time.Hour, 5)
		}, StatusPass, ""},
		"six failures in a row": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "msrc", time.Hour, 6)
		}, StatusWarn, "msrc"},
		"alert evaluation cursor is not a feed": {func(t *testing.T, db *testutil.TestDB) {
			setFeedState(t, db, "alert:batch", 30*24*time.Hour, 0)
		}, StatusPass, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			feeds := append(slices.Clone(ingest.KnownFeeds), "acme-psirt")
			for _, f := range feeds {
				setFeedState(t, db, f, time.Hour, 0)
			}
			tc.change(t, db)

			status, msg := runStandardCheck(t, StandardChecksConfig{DB: db.AppStore.Pool(), ConfiguredFeeds: generic}, "feed_schedule")
			if status != tc.status {
				t.Errorf("status = %q, want %q; message: %s", status, tc.status, msg)
			}
			for _, f := range append(feeds, "alert:batch") {
				if got := strings.Contains(msg, f); got != (f == tc.names) {
					t.Errorf("message %q names %s = %v, want %v", msg, f, got, !got)
				}
			}
		})
	}
}

// TestFeedCheck_PausedFailingFeed covers a feed someone paused because it kept failing: it
// is no problem to report, and the message still tells how often it had failed.
func TestFeedCheck_PausedFailingFeed(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	for _, f := range ingest.KnownFeeds {
		setFeedState(t, db, f, time.Hour, 0)
	}
	setFeedState(t, db, "ghsa", time.Hour, 12)
	if _, err := db.PauseFeed(t.Context(), "ghsa"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	for _, schedulerOff := range []bool{false, true} {
		cfg := StandardChecksConfig{DB: db.AppStore.Pool(), FeedSchedulerOff: schedulerOff}
		status, msg := runStandardCheck(t, cfg, "feed_schedule")
		if status != StatusPass || !strings.HasSuffix(msg, "; paused: ghsa (12 consecutive failures)") {
			t.Errorf("scheduler off %v: status = %q, message = %q, want a pass that names the paused feed and its failures",
				schedulerOff, status, msg)
		}
	}
}

// TestFeedCheck_FeedNoLongerConfigured covers the state a configured feed leaves behind when
// its file or preset is gone: nobody can run, pause or repair the feed, so its failures are
// no problem to report. The message names it, because a file that no longer loads looks the
// same as one removed on purpose.
func TestFeedCheck_FeedNoLongerConfigured(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	for _, f := range append(slices.Clone(ingest.KnownFeeds), "alert:batch") {
		setFeedState(t, db, f, time.Hour, 0)
	}
	setFeedState(t, db, "gone-failing", 30*24*time.Hour, 9)
	setFeedState(t, db, "gone-paused", 30*24*time.Hour, 0)
	if _, err := db.PauseFeed(t.Context(), "gone-paused"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	for _, schedulerOff := range []bool{false, true} {
		cfg := StandardChecksConfig{DB: db.AppStore.Pool(), FeedSchedulerOff: schedulerOff}
		status, msg := runStandardCheck(t, cfg, "feed_schedule")
		if status != StatusPass || !strings.HasSuffix(msg, "; not configured: gone-failing (9 consecutive failures), gone-paused") {
			t.Errorf("scheduler off %v: status = %q, message = %q, want a pass that names the two feeds", schedulerOff, status, msg)
		}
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
