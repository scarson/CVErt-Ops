// ABOUTME: Parses all application configuration from environment variables via caarlos0/env.
// ABOUTME: Call Load() once at startup; pass the resulting Config to subcommands.
package config

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// Config holds all application configuration sourced from environment variables.
// Field defaults match .env.example. Sensitive fields are masked in String().
type Config struct {
	// ── Database ─────────────────────────────────────────────────────────────────
	DatabaseURL string `env:"DATABASE_URL,required"`
	// DatabaseURLMigrate is the connection string used by `cvert-ops migrate`.
	// Should use a superuser/DDL role. Falls back to DatabaseURL if unset.
	DatabaseURLMigrate       string        `env:"DATABASE_URL_MIGRATE"`
	DBMaxConns               int32         `env:"DB_MAX_CONNS"           envDefault:"25"`
	DBMaxConnIdleTime        time.Duration `env:"DB_MAX_CONN_IDLE_TIME"  envDefault:"5m"`
	DBStatementTimeoutMS     int           `env:"DB_STATEMENT_TIMEOUT_MS"      envDefault:"14000"`
	DBLongStatementTimeoutMS int           `env:"DB_LONG_STATEMENT_TIMEOUT_MS" envDefault:"120000"`
	// DBQueryExecMode: "cache_describe" (PgBouncer-compatible) or "extended_protocol"
	// (named prepared statements, for direct connections only).
	DBQueryExecMode string `env:"DB_QUERY_EXEC_MODE" envDefault:"cache_describe"`

	// ── Server ───────────────────────────────────────────────────────────────────
	ListenAddr             string `env:"LISTEN_ADDR"              envDefault:":8080"`
	MetricsPort            string `env:"METRICS_PORT"             envDefault:"9090"`
	AppEnv                 string `env:"APP_ENV"                  envDefault:"development"`
	ExternalURL            string `env:"EXTERNAL_URL"             envDefault:"http://localhost:8080"`
	FrontendURL            string `env:"FRONTEND_URL"             envDefault:"/"`
	ShutdownTimeoutSeconds int    `env:"SHUTDOWN_TIMEOUT_SECONDS" envDefault:"60"`
	RegistrationMode       string `env:"REGISTRATION_MODE"        envDefault:"invite-only"`
	// MCPEnabled registers the MCP endpoint, POST /api/v1/mcp. Off by default until the
	// endpoint has been checked against the agent hosts it serves.
	MCPEnabled bool `env:"MCP_ENABLED" envDefault:"false"`
	// MCPWriteTools names the MCP write tools the endpoint offers, comma-separated:
	// add_watchlist_item, remove_watchlist_item. Empty offers none. Load trims and
	// deduplicates the names and refuses an empty one; the server refuses at startup a
	// name that is not a write tool, whether or not MCP_ENABLED is true.
	MCPWriteTools []string `env:"MCP_WRITE_TOOLS" envSeparator:","`

	// ── Auth — JWT ───────────────────────────────────────────────────────────────
	JWTSecret         string `env:"JWT_SECRET,required"`
	JWTSecretPrevious string `env:"JWT_SECRET_PREVIOUS"`
	JWTAlgorithm      string `env:"JWT_ALGORITHM" envDefault:"HS256"`

	// ── Auth — Cookies ───────────────────────────────────────────────────────────
	// Must be false for http://localhost; must be true in production with TLS.
	CookieSecure bool `env:"COOKIE_SECURE" envDefault:"false"`
	// DBSC (device-bound sessions in Chrome and Edge) is active when this and
	// CookieSecure are true. False stops new registrations; sessions already
	// bound keep renewing through the DBSC refresh endpoint.
	DBSCEnabled bool `env:"DBSC_ENABLED" envDefault:"true"`

	// ── Auth — Argon2id ──────────────────────────────────────────────────────────
	// Max simultaneous hash operations; each allocates ~19.5 MB.
	Argon2MaxConcurrent int `env:"ARGON2_MAX_CONCURRENT" envDefault:"5"`

	// ── Auth — Password Reset ────────────────────────────────────────────────
	PasswordResetTokenTTL   time.Duration `env:"PASSWORD_RESET_TOKEN_TTL"    envDefault:"1h"`
	PasswordResetMaxPerHour int           `env:"PASSWORD_RESET_MAX_PER_HOUR" envDefault:"3"`

	// ── Auth — Email Verification ────────────────────────────────────────────
	EmailVerificationTokenTTL   time.Duration `env:"EMAIL_VERIFICATION_TOKEN_TTL"       envDefault:"24h"`
	EmailVerificationMaxPerHour int           `env:"EMAIL_VERIFICATION_MAX_PER_HOUR" envDefault:"3"`

	// ── Invitation Mails ─────────────────────────────────────────────────────
	InvitationMaxPerAddressPerHour int `env:"INVITATION_MAX_PER_ADDRESS_PER_HOUR" envDefault:"3"`
	InvitationMaxPerOrgPerHour     int `env:"INVITATION_MAX_PER_ORG_PER_HOUR"     envDefault:"50"`

	// ── Auth — Account Lockout ───────────────────────────────────────────────
	LockoutThreshold int           `env:"LOCKOUT_THRESHOLD" envDefault:"5"`
	LockoutDuration  time.Duration `env:"LOCKOUT_DURATION"  envDefault:"15m"`

	// ── Auth — MFA ──────────────────────────────────────────────────────────
	MFARequiredSiteAdmins   bool          `env:"MFA_REQUIRED_SITE_ADMINS"   envDefault:"false"`
	MFARequiredOrgOwners    bool          `env:"MFA_REQUIRED_ORG_OWNERS"    envDefault:"false"`
	MFAEmailOTPTTL          time.Duration `env:"MFA_EMAIL_OTP_TTL"          envDefault:"10m"`
	MFAEmailOTPMaxPerHour   int           `env:"MFA_EMAIL_OTP_MAX_PER_HOUR" envDefault:"5"`
	MFAChallengeMaxAttempts int           `env:"MFA_CHALLENGE_MAX_ATTEMPTS" envDefault:"3"`
	MFAPendingTokenTTL      time.Duration `env:"MFA_PENDING_TOKEN_TTL"      envDefault:"5m"`

	// ── CORS ─────────────────────────────────────────────────────────────────
	// Comma-separated list of allowed origins (e.g. "https://app.example.com,https://admin.example.com").
	// Empty in production disables CORS. In development, defaults to localhost dev servers.
	CORSAllowedOrigins string `env:"CORS_ALLOWED_ORIGINS"`

	// ── OAuth — GitHub ───────────────────────────────────────────────────────────
	GitHubClientID     string `env:"GITHUB_CLIENT_ID"`
	GitHubClientSecret string `env:"GITHUB_CLIENT_SECRET"`

	// ── OAuth — Google ───────────────────────────────────────────────────────────
	GoogleClientID     string `env:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret string `env:"GOOGLE_CLIENT_SECRET"`

	// ── Email — SMTP ─────────────────────────────────────────────────────────────
	// SMTPHost is the mail server. Empty means that the instance has none and sends no email.
	SMTPHost     string `env:"SMTP_HOST"`
	SMTPPort     int    `env:"SMTP_PORT" envDefault:"1025"`
	SMTPFrom     string `env:"SMTP_FROM" envDefault:"cvert-ops@localhost"`
	SMTPUsername string `env:"SMTP_USERNAME"`
	SMTPPassword string `env:"SMTP_PASSWORD"`
	SMTPTLS      bool   `env:"SMTP_TLS"  envDefault:"false"`

	// ── AI — Google Gemini ───────────────────────────────────────────────────────
	GeminiAPIKey string `env:"GEMINI_API_KEY"`
	GeminiModel  string `env:"GEMINI_MODEL" envDefault:"gemini-3.5-flash-lite"`

	// ── AI — Quotas & Behavior ───────────────────────────────────────────────────
	GeminiTimeout              time.Duration `env:"GEMINI_TIMEOUT"                  envDefault:"30s"`
	AIQuotaEnabled             bool          `env:"AI_QUOTA_ENABLED"                envDefault:"true"`
	AINLSearchLimitFree        int           `env:"AI_NL_SEARCH_LIMIT_FREE"         envDefault:"10"`
	AINLSearchLimitPro         int           `env:"AI_NL_SEARCH_LIMIT_PRO"          envDefault:"100"`
	AINLSearchLimitEnterprise  int           `env:"AI_NL_SEARCH_LIMIT_ENTERPRISE"   envDefault:"1000"`
	AISummarizeLimitFree       int           `env:"AI_SUMMARIZE_LIMIT_FREE"         envDefault:"5"`
	AISummarizeLimitPro        int           `env:"AI_SUMMARIZE_LIMIT_PRO"          envDefault:"50"`
	AISummarizeLimitEnterprise int           `env:"AI_SUMMARIZE_LIMIT_ENTERPRISE"   envDefault:"500"`
	AICacheNLSearchTTL         time.Duration `env:"AI_CACHE_NL_SEARCH_TTL"          envDefault:"1h"`
	AICacheSummarizeTTL        time.Duration `env:"AI_CACHE_SUMMARIZE_TTL"          envDefault:"24h"`
	AILogRetentionDays         int           `env:"AI_LOG_RETENTION_DAYS"            envDefault:"90"`
	GeminiMock                 bool          `env:"GEMINI_MOCK"                     envDefault:"false"`

	// ── SIEM — Syslog forwarding ────────────────────────────────────────────────
	SIEMSyslogAddr   string `env:"SIEM_SYSLOG_ADDR"`                     // e.g., "udp://splunk:514"; empty = disabled
	SIEMSyslogFormat string `env:"SIEM_SYSLOG_FORMAT" envDefault:"json"` // "json" or "cef"

	// ── Secrets file (SIGHUP reload) ─────────────────────────────────────────────
	SecretsFile string `env:"CVERTOPS_SECRETS_FILE"`

	// ── Feed adapters ────────────────────────────────────────────────────────────
	NVDAPIKey string `env:"NVD_API_KEY"`
	FeedsDir  string `env:"CVERTOPS_FEEDS_DIR"`
	// FeedPresets names embedded vendor feed presets to run, comma-separated
	// (cvert-ops validate-feeds --list-presets lists them).
	FeedPresets []string `env:"CVERTOPS_FEED_PRESETS" envSeparator:","`

	// ── Notifications ────────────────────────────────────────────────────────────
	NotifyMaxConcurrentPerOrg int `env:"NOTIFY_MAX_CONCURRENT_PER_ORG" envDefault:"5"`
	NotifyDebounceSeconds     int `env:"NOTIFY_DEBOUNCE_SECONDS"       envDefault:"120"`
	WebhookSecretGraceHours   int `env:"WEBHOOK_SECRET_GRACE_HOURS"    envDefault:"24"`
	NotifyClaimBatchSize      int `env:"NOTIFY_CLAIM_BATCH_SIZE"       envDefault:"50"`
	NotifyMaxAttempts         int `env:"NOTIFY_MAX_ATTEMPTS"           envDefault:"4"`
	NotifyBackoffBaseSeconds  int `env:"NOTIFY_BACKOFF_BASE_SECONDS"   envDefault:"30"`

	// Webhook hosts allowed on private networks, for self-hosted receivers such
	// as an ntfy server on a LAN. Comma-separated. Empty (the default) keeps the
	// SSRF policy: private addresses blocked, ports 80 and 443 only. A listed
	// host may resolve only into WEBHOOK_PRIVATE_CIDRS, and may also use
	// WEBHOOK_PRIVATE_PORTS. Parsed and validated by notify.ParsePrivateDestinations.
	// Every org's channels may target a listed host, so on a multi-tenant
	// deployment list only hosts every tenant may reach.
	WebhookPrivateHosts string `env:"WEBHOOK_PRIVATE_HOSTS"`
	WebhookPrivateCIDRs string `env:"WEBHOOK_PRIVATE_CIDRS"`
	WebhookPrivatePorts string `env:"WEBHOOK_PRIVATE_PORTS"`

	// SSODomainVerification makes an org prove, by a DNS record, that it controls an SSO email
	// domain before SSO discovery uses it. False, for tests, uses a domain as soon as it is
	// listed, and marks none as verified.
	SSODomainVerification bool `env:"SSO_DOMAIN_VERIFICATION" envDefault:"true"`

	// SSO identity providers allowed on private networks, for an IdP such as
	// Keycloak on a LAN. Comma-separated. Empty (the default) keeps the SSRF
	// policy for every SSO request (discovery, keys, code exchange): private
	// addresses blocked, ports 80 and 443 only, and issuer URLs must use https.
	// A listed host may be an issuer over plain http, may resolve only into
	// SSO_PRIVATE_CIDRS, and may also use SSO_PRIVATE_PORTS. Parsed and
	// validated by notify.ParseSSOPrivateDestinations. Every org's SSO
	// connection may name a listed host, so on a multi-tenant deployment list
	// only hosts every tenant may reach.
	SSOPrivateHosts string `env:"SSO_PRIVATE_HOSTS"`
	SSOPrivateCIDRs string `env:"SSO_PRIVATE_CIDRS"`
	SSOPrivatePorts string `env:"SSO_PRIVATE_PORTS"`

	// ── Rate limiting ────────────────────────────────────────────────────────────
	// Comma-separated CIDRs of trusted reverse proxies; empty = no proxy.
	TrustedProxies    string        `env:"TRUSTED_PROXIES"`
	RateLimitEvictTTL time.Duration `env:"RATE_LIMIT_EVICT_TTL" envDefault:"15m"`

	// ── SCIM ────────────────────────────────────────────────────────────────────
	SCIMRateLimit float64 `env:"SCIM_RATE_LIMIT" envDefault:"50"` // requests per second per org

	// ── SSO ─────────────────────────────────────────────────────────────────────
	// SSOEncryptionKey is a 32-byte hex key that encrypts SSO client secrets, TOTP
	// secrets and webhook signing secrets. serve and worker refuse to start without
	// a valid one; Load leaves it optional for commands that do not need it to start.
	SSOEncryptionKey         string `env:"SSO_ENCRYPTION_KEY"`
	SSOEncryptionKeyPrevious string `env:"SSO_ENCRYPTION_KEY_PREVIOUS"` // previous key for rotation

	// ── Feed scheduler ──────────────────────────────────────────────────────────
	// False stops the automatic feed runs, built-in and generic. The alert evaluation
	// jobs, retention cleanup and digests run either way.
	FeedSchedulerEnabled bool `env:"FEED_SCHEDULER_ENABLED" envDefault:"true"`

	// ── Data retention ───────────────────────────────────────────────────────────
	RetentionCleanupEnabled   bool `env:"RETENTION_CLEANUP_ENABLED"    envDefault:"true"`
	RetentionCleanupBatchSize int  `env:"RETENTION_CLEANUP_BATCH_SIZE" envDefault:"10000"`
	// Per-table retention windows, checked by validateRetention: -1 keeps the data for
	// ever, any other value below 1 is refused. AI_LOG_RETENTION_DAYS above is one too.
	RetentionRawPayloadDays      int `env:"RETENTION_RAW_PAYLOAD_DAYS"              envDefault:"90"`
	RetentionFeedFetchLogDays    int `env:"RETENTION_FEED_FETCH_LOG_DAYS"           envDefault:"90"`
	RetentionAlertRuleRunsDays   int `env:"RETENTION_ALERT_RULE_RUNS_DAYS"          envDefault:"30"`
	RetentionAlertEventsDays     int `env:"RETENTION_ALERT_EVENTS_DAYS"             envDefault:"365"`
	RetentionNotifDeliveriesDays int `env:"RETENTION_NOTIFICATION_DELIVERIES_DAYS"  envDefault:"90"`
	RetentionAuditLogDays        int `env:"RETENTION_AUDIT_LOG_DAYS"                envDefault:"365"`
	RetentionJobQueueHours       int `env:"RETENTION_JOB_QUEUE_HOURS"               envDefault:"24"`
	RetentionSecurityEventsDays  int `env:"RETENTION_SECURITY_EVENTS_DAYS"          envDefault:"90"`
	// Days a soft-deleted watchlist item is kept before it is purged; values of 1 to 6
	// are raised to 7 so the alert evaluators can still resolve removed CVEs.
	RetentionWatchlistItemsDays int `env:"RETENTION_WATCHLIST_ITEMS_DAYS"          envDefault:"30"`
	RetentionMaxRuntimeSeconds  int `env:"RETENTION_MAX_RUNTIME_SECONDS"           envDefault:"300"`

	// ── Logging ──────────────────────────────────────────────────────────────────
	LogLevel  string `env:"LOG_LEVEL"  envDefault:"info"`
	LogFormat string `env:"LOG_FORMAT" envDefault:"json"`
}

// Load parses and returns Config from environment variables.
// Returns an error if any required field is missing or a setting is out of range.
func Load() (*Config, error) {
	cfg := &Config{}
	if err := env.Parse(cfg); err != nil {
		return nil, err
	}
	// Every use appends a path that starts with a slash.
	cfg.ExternalURL = strings.TrimRight(cfg.ExternalURL, "/")
	// With no delivery slot per org, every claimed delivery would be returned to
	// pending for ever while the worker reports itself healthy.
	if cfg.NotifyMaxConcurrentPerOrg < 1 {
		return nil, fmt.Errorf("NOTIFY_MAX_CONCURRENT_PER_ORG must be at least 1, got %d", cfg.NotifyMaxConcurrentPerOrg)
	}
	if err := cfg.validateRetention(); err != nil {
		return nil, err
	}
	tools, err := nameList("MCP_WRITE_TOOLS", cfg.MCPWriteTools)
	if err != nil {
		return nil, err
	}
	cfg.MCPWriteTools = tools
	return cfg, nil
}

// maxRetentionRuntimeSeconds is a minute below the 10 minutes that the worker pool gives
// a job, which leaves time for the last batch.
const maxRetentionRuntimeSeconds = 540

// validateRetention refuses retention settings that would delete data nobody meant to
// delete. A window of 0 expires every row at once, and a negative window other than the
// documented -1 is more likely a typing error than a wish to keep the data for ever. A
// batch size or a run time below 1 deletes nothing, and a run that could outlast its job
// would be cut off before it is recorded as completed, so it would start again every hour.
func (c *Config) validateRetention() error {
	for _, window := range []struct {
		setting string
		value   int
	}{
		{"RETENTION_RAW_PAYLOAD_DAYS", c.RetentionRawPayloadDays},
		{"RETENTION_FEED_FETCH_LOG_DAYS", c.RetentionFeedFetchLogDays},
		{"RETENTION_ALERT_RULE_RUNS_DAYS", c.RetentionAlertRuleRunsDays},
		{"RETENTION_ALERT_EVENTS_DAYS", c.RetentionAlertEventsDays},
		{"RETENTION_NOTIFICATION_DELIVERIES_DAYS", c.RetentionNotifDeliveriesDays},
		{"RETENTION_AUDIT_LOG_DAYS", c.RetentionAuditLogDays},
		{"RETENTION_JOB_QUEUE_HOURS", c.RetentionJobQueueHours},
		{"RETENTION_SECURITY_EVENTS_DAYS", c.RetentionSecurityEventsDays},
		{"RETENTION_WATCHLIST_ITEMS_DAYS", c.RetentionWatchlistItemsDays},
		{"AI_LOG_RETENTION_DAYS", c.AILogRetentionDays},
	} {
		if window.value < 1 && window.value != -1 {
			return fmt.Errorf("%s must be at least 1, or -1 to keep the data for ever, got %d", window.setting, window.value)
		}
	}
	if c.RetentionCleanupBatchSize < 1 {
		return fmt.Errorf("RETENTION_CLEANUP_BATCH_SIZE must be at least 1, got %d", c.RetentionCleanupBatchSize)
	}
	if c.RetentionMaxRuntimeSeconds < 1 || c.RetentionMaxRuntimeSeconds > maxRetentionRuntimeSeconds {
		return fmt.Errorf("RETENTION_MAX_RUNTIME_SECONDS must be from 1 to %d, got %d", maxRetentionRuntimeSeconds, c.RetentionMaxRuntimeSeconds)
	}
	return nil
}

// nameList returns the names of a comma-separated setting, each trimmed, the first of
// each repeated name kept, in the order given. A setting that is empty or blank as a whole
// names none; an empty name inside a list is refused.
func nameList(setting string, raw []string) ([]string, error) {
	if len(raw) == 1 && strings.TrimSpace(raw[0]) == "" {
		return nil, nil
	}
	var names []string
	for _, name := range raw {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("%s holds an empty name: separate names with single commas", setting)
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

// Migration holds the settings `cvert-ops migrate` reads. The migrate command
// only connects to the database, so it does not require the rest of Config:
// the one-shot migrate container never receives the JWT signing key.
type Migration struct {
	DatabaseURL        string `env:"DATABASE_URL,required"`
	DatabaseURLMigrate string `env:"DATABASE_URL_MIGRATE"`
}

// LoadMigration parses and returns Migration from environment variables.
func LoadMigration() (*Migration, error) {
	cfg := &Migration{}
	if err := env.Parse(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// URL returns the connection string migrations run on: DatabaseURLMigrate, or
// DatabaseURL if that is unset.
func (m *Migration) URL() string {
	if m.DatabaseURLMigrate != "" {
		return m.DatabaseURLMigrate
	}
	return m.DatabaseURL
}

// IsDevelopment reports whether the application is running in development mode.
func (c *Config) IsDevelopment() bool {
	return c.AppEnv == "development"
}

// LogValue implements slog.LogValuer, masking credential fields so that
// logging a *Config never leaks secrets into log output.
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("listen_addr", c.ListenAddr),
		slog.String("app_env", c.AppEnv),
		slog.String("external_url", c.ExternalURL),
		slog.String("frontend_url", c.FrontendURL),
		slog.Bool("cookie_secure", c.CookieSecure),
		slog.Bool("dbsc_enabled", c.DBSCEnabled),
		slog.Bool("sso_domain_verification", c.SSODomainVerification),
		slog.String("registration_mode", c.RegistrationMode),
		slog.String("jwt_secret", masked(c.JWTSecret)),
		slog.String("jwt_secret_previous", masked(c.JWTSecretPrevious)),
		slog.String("github_client_id", c.GitHubClientID),
		slog.String("github_client_secret", masked(c.GitHubClientSecret)),
		slog.String("google_client_id", c.GoogleClientID),
		slog.String("google_client_secret", masked(c.GoogleClientSecret)),
		slog.String("smtp_password", masked(c.SMTPPassword)),
		slog.String("gemini_api_key", masked(c.GeminiAPIKey)),
		slog.Bool("ai_quota_enabled", c.AIQuotaEnabled),
		slog.Duration("gemini_timeout", c.GeminiTimeout),
		slog.Bool("gemini_mock", c.GeminiMock),
		slog.String("nvd_api_key", masked(c.NVDAPIKey)),
		slog.String("sso_encryption_key", masked(c.SSOEncryptionKey)),
		slog.String("sso_encryption_key_previous", masked(c.SSOEncryptionKeyPrevious)),
		slog.String("siem_syslog_addr", c.SIEMSyslogAddr),
		slog.String("siem_syslog_format", c.SIEMSyslogFormat),
	)
}

// masked returns "***" if s is non-empty, otherwise "".
func masked(s string) string {
	if s == "" {
		return ""
	}
	return "***"
}
