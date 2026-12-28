// ABOUTME: Unit tests for config package — IsDevelopment, LogValue masking, and defaults.
// ABOUTME: Uses env vars directly (no network or Postgres dependency).
package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestIsDevelopment(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		appEnv string
		want   bool
	}{
		{"development", "development", true},
		{"production", "production", false},
		{"staging", "staging", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{AppEnv: tc.appEnv} //nolint:exhaustruct // test: only relevant field
			if got := cfg.IsDevelopment(); got != tc.want {
				t.Errorf("IsDevelopment() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMasked(t *testing.T) {
	t.Parallel()
	if got := masked(""); got != "" {
		t.Errorf(`masked("") = %q, want ""`, got)
	}
	if got := masked("supersecret"); got != "***" {
		t.Errorf(`masked("supersecret") = %q, want "***"`, got)
	}
}

func TestLogValue_MasksSecrets(t *testing.T) {
	t.Parallel()
	cfg := &Config{ //nolint:exhaustruct,gosec // test: only relevant fields; G101 false positive on test fixtures
		JWTSecret:          "my-jwt-secret-for-test",
		GeminiAPIKey:       "gk-12345",
		GitHubClientSecret: "ghs-secret",
		GoogleClientSecret: "ggl-secret",
		SMTPPassword:       "smtp-pass",
		NVDAPIKey:          "nvd-key",
		SSOEncryptionKey:   "sso-key",
	}

	logVal := cfg.LogValue()
	attrs := logVal.Group()

	for _, attr := range attrs {
		switch attr.Key {
		case "jwt_secret", "gemini_api_key", "github_client_secret",
			"google_client_secret", "smtp_password", "nvd_api_key",
			"sso_encryption_key":
			if attr.Value.String() != "***" {
				t.Errorf("LogValue: %s = %q, want masked (***)", attr.Key, attr.Value.String())
			}
		}
	}
}

func TestLogValue_EmptySecretsNotMasked(t *testing.T) {
	t.Parallel()
	cfg := &Config{} //nolint:exhaustruct // test: empty config

	logVal := cfg.LogValue()
	attrs := logVal.Group()

	for _, attr := range attrs {
		switch attr.Key {
		case "jwt_secret", "gemini_api_key", "github_client_secret",
			"google_client_secret", "smtp_password", "nvd_api_key",
			"sso_encryption_key":
			if attr.Value.String() != "" {
				t.Errorf("LogValue: %s = %q for empty secret, want empty", attr.Key, attr.Value.String())
			}
		}
	}
}

// TestLogValue_ReportsDBSCSwitches verifies that the configuration summary
// reports both switches DBSC depends on, so an operator can see from the startup
// log whether DBSC is active.
func TestLogValue_ReportsDBSCSwitches(t *testing.T) {
	t.Parallel()
	for _, want := range []bool{true, false} {
		cfg := &Config{CookieSecure: !want, DBSCEnabled: want} //nolint:exhaustruct // test: only relevant fields
		got := map[string]any{}
		for _, attr := range cfg.LogValue().Group() {
			got[attr.Key] = attr.Value.Any()
		}
		if got["dbsc_enabled"] != want || got["cookie_secure"] != !want {
			t.Errorf("LogValue with DBSCEnabled=%v CookieSecure=%v: dbsc_enabled=%v cookie_secure=%v",
				want, !want, got["dbsc_enabled"], got["cookie_secure"])
		}
	}
}

func TestLoadMigration_NeedsOnlyDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://app@localhost/db")
	t.Setenv("JWT_SECRET", "")

	cfg, err := LoadMigration()
	if err != nil {
		t.Fatalf("LoadMigration: %v", err)
	}
	if got := cfg.URL(); got != "postgres://app@localhost/db" {
		t.Errorf("URL() = %q, want DATABASE_URL", got)
	}

	t.Setenv("DATABASE_URL_MIGRATE", "postgres://admin@localhost/db")
	cfg, err = LoadMigration()
	if err != nil {
		t.Fatalf("LoadMigration with DATABASE_URL_MIGRATE: %v", err)
	}
	if got := cfg.URL(); got != "postgres://admin@localhost/db" {
		t.Errorf("URL() = %q, want DATABASE_URL_MIGRATE", got)
	}
}

// TestLoad_EncryptionKeyOptional keeps SSO_ENCRYPTION_KEY optional in Load: serve
// and worker require it in their own validation, and doctor, quota and
// validate-feeds load this config without it.
func TestLoad_EncryptionKeyOptional(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "test-secret-for-defaults")
	for _, name := range []string{"SSO_ENCRYPTION_KEY", "SSO_ENCRYPTION_KEY_PREVIOUS"} {
		t.Setenv(name, "") // restores the caller's value after the test
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load without SSO_ENCRYPTION_KEY: %v", err)
	}
	if cfg.SSOEncryptionKey != "" {
		t.Errorf("SSOEncryptionKey = %q, want empty", cfg.SSOEncryptionKey)
	}
}

// TestLoad_RefusesNotifyMaxConcurrentPerOrgBelowOne covers a per-org delivery limit
// that would let no delivery run: with 0 every claimed delivery is returned to pending
// for ever, and a negative value cannot size the per-org slots.
func TestLoad_RefusesNotifyMaxConcurrentPerOrgBelowOne(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "test-secret-for-defaults")

	for _, value := range []string{"0", "-1"} {
		t.Setenv("NOTIFY_MAX_CONCURRENT_PER_ORG", value)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "NOTIFY_MAX_CONCURRENT_PER_ORG") {
			t.Errorf("Load with NOTIFY_MAX_CONCURRENT_PER_ORG=%s: err = %v, want an error naming the setting", value, err)
		}
	}

	t.Setenv("NOTIFY_MAX_CONCURRENT_PER_ORG", "1")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load with NOTIFY_MAX_CONCURRENT_PER_ORG=1: %v", err)
	}
	if cfg.NotifyMaxConcurrentPerOrg != 1 {
		t.Errorf("NotifyMaxConcurrentPerOrg = %d, want 1", cfg.NotifyMaxConcurrentPerOrg)
	}
}

// TestLoad_RetentionWindows covers the retention settings: a window of -1 keeps the data
// for ever, and a value that would delete everything (0, or a negative other than -1) or
// delete nothing (a batch size below 1) is refused.
func TestLoad_RetentionWindows(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "test-secret-for-defaults")

	windows := map[string]func(*Config) int{
		"RETENTION_RAW_PAYLOAD_DAYS":             func(c *Config) int { return c.RetentionRawPayloadDays },
		"RETENTION_FEED_FETCH_LOG_DAYS":          func(c *Config) int { return c.RetentionFeedFetchLogDays },
		"RETENTION_ALERT_RULE_RUNS_DAYS":         func(c *Config) int { return c.RetentionAlertRuleRunsDays },
		"RETENTION_ALERT_EVENTS_DAYS":            func(c *Config) int { return c.RetentionAlertEventsDays },
		"RETENTION_NOTIFICATION_DELIVERIES_DAYS": func(c *Config) int { return c.RetentionNotifDeliveriesDays },
		"RETENTION_AUDIT_LOG_DAYS":               func(c *Config) int { return c.RetentionAuditLogDays },
		"RETENTION_JOB_QUEUE_HOURS":              func(c *Config) int { return c.RetentionJobQueueHours },
		"RETENTION_SECURITY_EVENTS_DAYS":         func(c *Config) int { return c.RetentionSecurityEventsDays },
		"RETENTION_WATCHLIST_ITEMS_DAYS":         func(c *Config) int { return c.RetentionWatchlistItemsDays },
		"AI_LOG_RETENTION_DAYS":                  func(c *Config) int { return c.AILogRetentionDays },
	}
	check := func(setting string, get func(*Config) int, accepted map[string]int, refused []string) {
		t.Run(setting, func(t *testing.T) {
			for value, want := range accepted {
				t.Setenv(setting, value)
				cfg, err := Load()
				if err != nil {
					t.Errorf("Load with %s=%s: %v", setting, value, err)
				} else if got := get(cfg); got != want {
					t.Errorf("%s=%s: got %d, want %d", setting, value, got, want)
				}
			}
			for _, value := range refused {
				t.Setenv(setting, value)
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), setting) {
					t.Errorf("Load with %s=%s: err = %v, want an error naming the setting", setting, value, err)
				}
			}
		})
	}
	for setting, get := range windows {
		check(setting, get, map[string]int{"-1": -1, "1": 1}, []string{"0", "-2"})
	}
	check("RETENTION_CLEANUP_BATCH_SIZE", func(c *Config) int { return c.RetentionCleanupBatchSize },
		map[string]int{"1": 1}, []string{"0", "-1"})
	// A run with no time deletes nothing, and one with more than a job may take is cut off
	// before it can be recorded as completed.
	check("RETENTION_MAX_RUNTIME_SECONDS", func(c *Config) int { return c.RetentionMaxRuntimeSeconds },
		map[string]int{"1": 1, "540": 540}, []string{"0", "-1", "541"})
}

// TestLoad_ExternalURLWithoutTrailingSlash covers the base of every link and callback URL:
// each use appends a path that starts with a slash.
func TestLoad_ExternalURLWithoutTrailingSlash(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "test-secret-for-defaults")
	for value, want := range map[string]string{
		"https://cvert.example.com":           "https://cvert.example.com",
		"https://cvert.example.com/":          "https://cvert.example.com",
		"https://cvert.example.com//":         "https://cvert.example.com",
		"https://cvert.example.com/security/": "https://cvert.example.com/security",
	} {
		t.Setenv("EXTERNAL_URL", value)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load with EXTERNAL_URL %q: %v", value, err)
		}
		if cfg.ExternalURL != want {
			t.Errorf("EXTERNAL_URL %q loaded as %q, want %q", value, cfg.ExternalURL, want)
		}
	}
}

func TestLoad_Defaults(t *testing.T) {
	// Set only the required env vars; all envDefault fields should get defaults.
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "test-secret-for-defaults")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	defaults := []struct {
		name string
		got  any
		want any
	}{
		// Database
		{"DBMaxConns", cfg.DBMaxConns, int32(25)},
		{"DBMaxConnIdleTime", cfg.DBMaxConnIdleTime, 5 * time.Minute},
		{"DBStatementTimeoutMS", cfg.DBStatementTimeoutMS, 14000},
		{"DBLongStatementTimeoutMS", cfg.DBLongStatementTimeoutMS, 120000},
		{"DBQueryExecMode", cfg.DBQueryExecMode, "cache_describe"},
		// Server
		{"ListenAddr", cfg.ListenAddr, ":8080"},
		{"AppEnv", cfg.AppEnv, "development"},
		{"ExternalURL", cfg.ExternalURL, "http://localhost:8080"},
		{"ShutdownTimeoutSeconds", cfg.ShutdownTimeoutSeconds, 60},
		{"RegistrationMode", cfg.RegistrationMode, "invite-only"},
		// Auth
		{"JWTAlgorithm", cfg.JWTAlgorithm, "HS256"},
		{"CookieSecure", cfg.CookieSecure, false},
		{"DBSCEnabled", cfg.DBSCEnabled, true},
		{"SSODomainVerification", cfg.SSODomainVerification, true},
		{"Argon2MaxConcurrent", cfg.Argon2MaxConcurrent, 5},
		// Email
		{"SMTPHost", cfg.SMTPHost, ""},
		{"SMTPPort", cfg.SMTPPort, 1025},
		{"SMTPFrom", cfg.SMTPFrom, "cvert-ops@localhost"},
		{"SMTPTLS", cfg.SMTPTLS, false},
		// AI
		{"GeminiModel", cfg.GeminiModel, "gemini-3.5-flash-lite"},
		{"GeminiTimeout", cfg.GeminiTimeout, 30 * time.Second},
		{"AIQuotaEnabled", cfg.AIQuotaEnabled, true},
		{"AINLSearchLimitFree", cfg.AINLSearchLimitFree, 10},
		{"AINLSearchLimitPro", cfg.AINLSearchLimitPro, 100},
		{"AINLSearchLimitEnterprise", cfg.AINLSearchLimitEnterprise, 1000},
		{"AISummarizeLimitFree", cfg.AISummarizeLimitFree, 5},
		{"AISummarizeLimitPro", cfg.AISummarizeLimitPro, 50},
		{"AISummarizeLimitEnterprise", cfg.AISummarizeLimitEnterprise, 500},
		{"AICacheNLSearchTTL", cfg.AICacheNLSearchTTL, 1 * time.Hour},
		{"AICacheSummarizeTTL", cfg.AICacheSummarizeTTL, 24 * time.Hour},
		{"AILogRetentionDays", cfg.AILogRetentionDays, 90},
		{"GeminiMock", cfg.GeminiMock, false},
		// Notifications
		{"NotifyMaxConcurrentPerOrg", cfg.NotifyMaxConcurrentPerOrg, 5},
		{"NotifyDebounceSeconds", cfg.NotifyDebounceSeconds, 120},
		{"WebhookSecretGraceHours", cfg.WebhookSecretGraceHours, 24},
		{"NotifyClaimBatchSize", cfg.NotifyClaimBatchSize, 50},
		{"NotifyMaxAttempts", cfg.NotifyMaxAttempts, 4},
		{"NotifyBackoffBaseSeconds", cfg.NotifyBackoffBaseSeconds, 30},
		// Rate limiting
		{"RateLimitEvictTTL", cfg.RateLimitEvictTTL, 15 * time.Minute},
		// Data retention
		{"RetentionCleanupEnabled", cfg.RetentionCleanupEnabled, true},
		{"RetentionCleanupBatchSize", cfg.RetentionCleanupBatchSize, 10000},
		{"RetentionRawPayloadDays", cfg.RetentionRawPayloadDays, 90},
		{"RetentionFeedFetchLogDays", cfg.RetentionFeedFetchLogDays, 90},
		{"RetentionAlertRuleRunsDays", cfg.RetentionAlertRuleRunsDays, 30},
		{"RetentionAlertEventsDays", cfg.RetentionAlertEventsDays, 365},
		{"RetentionNotifDeliveriesDays", cfg.RetentionNotifDeliveriesDays, 90},
		{"RetentionAuditLogDays", cfg.RetentionAuditLogDays, 365},
		{"RetentionJobQueueHours", cfg.RetentionJobQueueHours, 24},
		{"RetentionWatchlistItemsDays", cfg.RetentionWatchlistItemsDays, 30},
		{"RetentionMaxRuntimeSeconds", cfg.RetentionMaxRuntimeSeconds, 300},
		// MFA
		{"MFARequiredSiteAdmins", cfg.MFARequiredSiteAdmins, false},
		{"MFARequiredOrgOwners", cfg.MFARequiredOrgOwners, false},
		{"MFAEmailOTPTTL", cfg.MFAEmailOTPTTL, 10 * time.Minute},
		{"MFAEmailOTPMaxPerHour", cfg.MFAEmailOTPMaxPerHour, 5},
		{"MFAChallengeMaxAttempts", cfg.MFAChallengeMaxAttempts, 3},
		{"MFAPendingTokenTTL", cfg.MFAPendingTokenTTL, 5 * time.Minute},
		// Logging
		{"LogLevel", cfg.LogLevel, "info"},
		{"LogFormat", cfg.LogFormat, "json"},
	}

	for _, tc := range defaults {
		if tc.got != tc.want {
			t.Errorf("%s: got %v (%T), want %v (%T)", tc.name, tc.got, tc.got, tc.want, tc.want)
		}
	}
}

func TestMFAConfigDefaults(t *testing.T) {
	// Set only required vars, let MFA fields use defaults.
	t.Setenv("JWT_SECRET", "test-secret-min-32-chars-long-xx")
	t.Setenv("DATABASE_URL", "postgres://localhost/test")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.MFARequiredSiteAdmins != false {
		t.Errorf("MFARequiredSiteAdmins: got %v, want false", cfg.MFARequiredSiteAdmins)
	}
	if cfg.MFARequiredOrgOwners != false {
		t.Errorf("MFARequiredOrgOwners: got %v, want false", cfg.MFARequiredOrgOwners)
	}
	if cfg.MFAEmailOTPTTL != 10*time.Minute {
		t.Errorf("MFAEmailOTPTTL: got %v, want %v", cfg.MFAEmailOTPTTL, 10*time.Minute)
	}
	if cfg.MFAEmailOTPMaxPerHour != 5 {
		t.Errorf("MFAEmailOTPMaxPerHour: got %v, want 5", cfg.MFAEmailOTPMaxPerHour)
	}
	if cfg.MFAChallengeMaxAttempts != 3 {
		t.Errorf("MFAChallengeMaxAttempts: got %v, want 3", cfg.MFAChallengeMaxAttempts)
	}
	if cfg.MFAPendingTokenTTL != 5*time.Minute {
		t.Errorf("MFAPendingTokenTTL: got %v, want %v", cfg.MFAPendingTokenTTL, 5*time.Minute)
	}
}
