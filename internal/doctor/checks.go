// ABOUTME: Concrete health check implementations for the doctor framework.
// ABOUTME: Covers DB, migrations, RLS, JWT, SMTP, disk, encryption, feeds, security headers, SSRF, and CORS.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/doyensec/safeurl"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/securityheaders"
	"github.com/scarson/cvert-ops/internal/store"
)

// ── Database connectivity ────────────────────────────────────────────────────

// DBConnectivityCheck verifies the database is reachable and responds within 1s.
type DBConnectivityCheck struct {
	DB *pgxpool.Pool
}

// Name implements Check.
func (c *DBConnectivityCheck) Name() string { return "database_connectivity" }

// Run implements Check.
func (c *DBConnectivityCheck) Run(ctx context.Context) (string, string, error) {
	if c.DB == nil {
		return StatusFail, "database pool is nil", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()

	start := time.Now()
	if err := c.DB.Ping(ctx); err != nil {
		return StatusFail, fmt.Sprintf("ping failed: %v", err), nil
	}
	latency := time.Since(start)
	return StatusPass, fmt.Sprintf("connected (latency %s)", latency.Round(time.Millisecond)), nil
}

// ── Migration currency ──────────────────────────────────────────────────────

// MigrationCheck verifies the applied schema version matches the expected version.
type MigrationCheck struct {
	DB              *pgxpool.Pool
	ExpectedVersion int
}

// Name implements Check.
func (c *MigrationCheck) Name() string { return "migration_currency" }

// Run implements Check.
func (c *MigrationCheck) Run(ctx context.Context) (string, string, error) {
	if c.DB == nil {
		return StatusFail, "database pool is nil", nil
	}
	var version int
	var dirty bool
	err := c.DB.QueryRow(ctx,
		"SELECT version, dirty FROM schema_migrations ORDER BY version DESC LIMIT 1",
	).Scan(&version, &dirty)
	if err != nil {
		return StatusFail, fmt.Sprintf("query failed: %v", err), nil
	}
	if dirty {
		return StatusFail, fmt.Sprintf("schema version %d is dirty (migration failed mid-apply)", version), nil
	}
	if version != c.ExpectedVersion {
		return StatusWarn, fmt.Sprintf("schema version %d, expected %d", version, c.ExpectedVersion), nil
	}
	return StatusPass, fmt.Sprintf("schema version %d (current)", version), nil
}

// ── DB role permissions ─────────────────────────────────────────────────────

// DBRoleCheck verifies the app DB role has NOBYPASSRLS and is not SUPERUSER.
type DBRoleCheck struct {
	DB *pgxpool.Pool
}

// Name implements Check.
func (c *DBRoleCheck) Name() string { return "db_role_permissions" }

// Run implements Check.
func (c *DBRoleCheck) Run(ctx context.Context) (string, string, error) {
	if c.DB == nil {
		return StatusFail, "database pool is nil", nil
	}
	var rolsuper, rolbypassrls bool
	err := c.DB.QueryRow(ctx,
		"SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
	).Scan(&rolsuper, &rolbypassrls)
	if err != nil {
		return StatusFail, fmt.Sprintf("query pg_roles: %v", err), nil
	}
	if rolsuper {
		return StatusFail, "app role is SUPERUSER — must not be", nil
	}
	if rolbypassrls {
		return StatusFail, "app role has BYPASSRLS — must have NOBYPASSRLS", nil
	}
	return StatusPass, "role has NOBYPASSRLS, no SUPERUSER", nil
}

// ── RLS enforcement ─────────────────────────────────────────────────────────

// rlsExceptions names the org-scoped tables, as orgScopedTablesQuery finds them, that
// are meant to have no row-level security, each with the reason.
var rlsExceptions = map[string]string{
	// The instance-wide security log. org_id is the optional context of an event, and
	// many events, such as a failed sign-in, belong to no org. Only site admins read it.
	"security_events": "instance-wide log read only by site admins",
}

// orgScopedTablesQuery lists the tables and views that hold one org's data and whether
// row-level security is enabled and forced on each. A table is org-scoped if it has an
// org_id column, or refers by foreign key to organizations or to another org-scoped table:
// such a table needs its own org_id and policy, because a parent's policy does not protect
// it. A view is org-scoped if it reads an org-scoped relation. It counts as protected only
// with security_invoker, without which it reads with its owner's rights, whom policies may
// not bind; a materialized view cannot be protected.
const orgScopedTablesQuery = `
WITH RECURSIVE relations AS (
	SELECT c.oid, c.relname,
		CASE c.relkind WHEN 'v' THEN i.invoker WHEN 'm' THEN false ELSE c.relrowsecurity END AS enabled,
		CASE c.relkind WHEN 'v' THEN i.invoker WHEN 'm' THEN false ELSE c.relforcerowsecurity END AS forced
	FROM pg_class c
	JOIN pg_namespace n ON n.oid = c.relnamespace
	CROSS JOIN LATERAL (
		SELECT coalesce(bool_or(option_value::boolean), false) AS invoker
		FROM pg_options_to_table(c.reloptions) WHERE option_name = 'security_invoker'
	) i
	WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm')
),
sources AS (
	SELECT conrelid AS oid, confrelid AS source FROM pg_constraint WHERE contype = 'f'
	UNION
	SELECT r.ev_class, d.refobjid
	FROM pg_rewrite r
	JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
	WHERE d.refclassid = 'pg_class'::regclass AND d.refobjid <> r.ev_class
),
scoped AS (
	SELECT t.oid
	FROM relations t
	WHERE EXISTS (
		SELECT 1 FROM pg_attribute a
		WHERE a.attrelid = t.oid AND a.attname = 'org_id' AND NOT a.attisdropped
	) OR EXISTS (
		SELECT 1 FROM pg_constraint f
		WHERE f.conrelid = t.oid AND f.contype = 'f' AND f.confrelid = to_regclass('public.organizations')
	)
	UNION
	SELECT f.oid
	FROM sources f
	JOIN scoped s ON f.source = s.oid
)
SELECT t.relname, t.enabled, t.forced
FROM relations t
JOIN scoped s ON s.oid = t.oid
ORDER BY t.relname`

// RLSCheck verifies that every org-scoped table has row-level security enabled and
// forced, and that no view goes round it. It finds the tables in the database catalog, so a table needs no registration
// here to be checked. FORCE matters when the app connects as the tables' owner, whom
// policies do not bind otherwise.
type RLSCheck struct {
	DB *pgxpool.Pool
}

// Name implements Check.
func (c *RLSCheck) Name() string { return "rls_enforcement" }

// Run implements Check.
func (c *RLSCheck) Run(ctx context.Context) (string, string, error) {
	if c.DB == nil {
		return StatusFail, "database pool is nil", nil
	}

	rows, err := c.DB.Query(ctx, orgScopedTablesQuery)
	if err != nil {
		return StatusFail, fmt.Sprintf("query org-scoped tables: %v", err), nil
	}
	var table string
	var enabled, forced bool
	var checked int
	var unprotected []string
	_, err = pgx.ForEachRow(rows, []any{&table, &enabled, &forced}, func() error {
		if _, ok := rlsExceptions[table]; ok {
			return nil
		}
		checked++
		switch {
		case !enabled:
			unprotected = append(unprotected, table+" (not enabled)")
		case !forced:
			unprotected = append(unprotected, table+" (not forced)")
		}
		return nil
	})
	if err != nil {
		return StatusFail, fmt.Sprintf("read org-scoped tables: %v", err), nil
	}

	if checked == 0 {
		return StatusWarn, "no org-scoped tables found — have the migrations run?", nil
	}
	if len(unprotected) > 0 {
		return StatusFail, fmt.Sprintf("row-level security missing on: %s", strings.Join(unprotected, ", ")), nil
	}
	return StatusPass, fmt.Sprintf("all %d org-scoped tables and views have RLS enabled and forced", checked), nil
}

// ── Encryption sentinel ─────────────────────────────────────────────────────

// EncryptionSentinelCheck verifies the encryption sentinel can be decrypted.
type EncryptionSentinelCheck struct {
	DB          *pgxpool.Pool
	Key         [32]byte
	PreviousKey [32]byte
}

// Name implements Check.
func (c *EncryptionSentinelCheck) Name() string { return "encryption_sentinel" }

// Run implements Check.
func (c *EncryptionSentinelCheck) Run(ctx context.Context) (string, string, error) {
	if c.DB == nil {
		return StatusFail, "database pool is nil", nil
	}

	var value []byte
	err := c.DB.QueryRow(ctx,
		"SELECT value FROM system_settings WHERE key = $1", store.EncryptionSentinelSetting,
	).Scan(&value)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// serve and worker write the sentinel at startup; neither has run yet.
			return StatusWarn, "encryption sentinel not initialized — start `serve` or `worker` once", nil
		}
		return StatusFail, fmt.Sprintf("query system_settings: %v", err), nil
	}

	if err := crypto.DecryptSentinel(c.Key, c.PreviousKey, value); err != nil {
		return StatusFail, fmt.Sprintf("sentinel decryption failed: %v — encryption key may have changed", err), nil
	}
	return StatusPass, "encryption sentinel decrypted successfully", nil
}

// ── JWT configuration ───────────────────────────────────────────────────────

// JWTCheck verifies the JWT secret meets minimum length requirements.
type JWTCheck struct {
	Secret         string
	PreviousSecret string
}

// Name implements Check.
func (c *JWTCheck) Name() string { return "jwt_configuration" }

// Run implements Check.
func (c *JWTCheck) Run(_ context.Context) (string, string, error) {
	if len(c.Secret) < 32 {
		return StatusFail, fmt.Sprintf("JWT_SECRET is %d bytes, minimum 32 required", len(c.Secret)), nil
	}
	if c.PreviousSecret != "" && len(c.PreviousSecret) < 32 {
		return StatusWarn, fmt.Sprintf("JWT_SECRET_PREVIOUS is %d bytes, minimum 32 recommended", len(c.PreviousSecret)), nil
	}
	return StatusPass, "JWT_SECRET meets minimum length (>= 32 bytes)", nil
}

// ── SMTP connectivity ───────────────────────────────────────────────────────

// SMTPCheck verifies SMTP connectivity by dialing the configured host.
// If Host is empty, the check passes with a skip message.
type SMTPCheck struct {
	Host string
	Port int
}

// Name implements Check.
func (c *SMTPCheck) Name() string { return "smtp_connectivity" }

// Run implements Check.
func (c *SMTPCheck) Run(ctx context.Context) (string, string, error) {
	if c.Host == "" {
		return StatusPass, "SMTP not configured — skipped", nil
	}
	addr := net.JoinHostPort(c.Host, fmt.Sprintf("%d", c.Port))
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return StatusFail, fmt.Sprintf("SMTP dial %s failed: %v", addr, err), nil
	}
	_ = conn.Close()
	return StatusPass, fmt.Sprintf("SMTP reachable at %s", addr), nil
}

// ── Disk/temp space ─────────────────────────────────────────────────────────

// DiskCheck verifies a writable temp directory exists.
type DiskCheck struct{}

// Name implements Check.
func (c *DiskCheck) Name() string { return "disk_temp_space" }

// Run implements Check.
func (c *DiskCheck) Run(_ context.Context) (string, string, error) {
	f, err := os.CreateTemp("", "cvert-doctor-*")
	if err != nil {
		return StatusFail, fmt.Sprintf("cannot create temp file: %v", err), nil
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name) //nolint:gosec // G304: path comes from os.CreateTemp, not user input
	return StatusPass, fmt.Sprintf("writable temp directory: %s", os.TempDir()), nil
}

// ── Feed schedule ───────────────────────────────────────────────────────────

// feedStaleGrace is added to a feed's stale age, so that a feed with a short interval is
// not reported while one ordinary run is waiting or in progress.
const feedStaleGrace = time.Hour

// feedFailureThreshold is the number of consecutive failures from which a feed is reported.
// It is the count at which the alert rule FeedConsecutiveFailures fires
// (deploy/grafana/alerts.yml).
const feedFailureThreshold = 6

// FeedCheck verifies that scheduled feeds are up to date and that no feed is persistently
// failing.
type FeedCheck struct {
	DB *pgxpool.Pool
	// Schedule lists the feeds that are meant to run, with their intervals. A feed is
	// stale once its last success is older than two intervals plus feedStaleGrace: one
	// whole run has been missed. A paused feed is named, with its failures, but not judged:
	// only a site admin pauses a feed. So is a feed with a stored state that is neither
	// registered nor scheduled, because its file or preset is gone: nobody can repair it.
	Schedule []ingest.FeedScheduleEntry
	// SchedulerOff means that nothing starts the scheduled feeds, so none is judged by its
	// schedule. Persistent failures are still reported.
	SchedulerOff bool
}

// Name implements Check.
func (c *FeedCheck) Name() string { return "feed_schedule" }

// feedState is the part of a feed_sync_state row the check reads.
type feedState struct {
	name                string
	lastSuccess, paused *time.Time
	failures            int
	lastError           *string
}

// Run implements Check.
func (c *FeedCheck) Run(ctx context.Context) (string, string, error) {
	if c.DB == nil {
		return StatusFail, "database pool is nil", nil
	}

	rows, err := c.DB.Query(ctx,
		"SELECT feed_name, last_success_at, paused_at, consecutive_failures, last_error FROM feed_sync_state ORDER BY feed_name",
	)
	if err != nil {
		return StatusFail, fmt.Sprintf("query feed_sync_state: %v", err), nil
	}
	states := make(map[string]feedState)
	var failing, paused, unconfigured []string
	var row feedState
	_, err = pgx.ForEachRow(rows, []any{&row.name, &row.lastSuccess, &row.paused, &row.failures, &row.lastError}, func() error {
		states[row.name] = row
		detail := row.name
		if row.failures > 0 {
			detail = fmt.Sprintf("%s (%d consecutive failures)", row.name, row.failures)
		}
		switch {
		case strings.HasPrefix(row.name, "alert:"):
			// State of an alert evaluation job, not a feed.
		case !c.configured(row.name):
			unconfigured = append(unconfigured, detail)
		case row.paused != nil:
			paused = append(paused, detail)
		case row.failures >= feedFailureThreshold:
			if row.lastError != nil && *row.lastError != "" {
				detail += ": " + *row.lastError
			}
			failing = append(failing, detail)
		}
		return nil
	})
	if err != nil {
		return StatusFail, fmt.Sprintf("read feed_sync_state: %v", err), nil
	}

	var neverSucceeded, stale []string
	now := time.Now()
	schedule := c.Schedule
	if c.SchedulerOff {
		schedule = nil
	}
	for _, entry := range schedule {
		state := states[entry.FeedName]
		switch {
		case state.paused != nil:
			// Named in the message whether or not it is scheduled.
		case state.lastSuccess == nil:
			neverSucceeded = append(neverSucceeded, entry.FeedName)
		case now.Sub(*state.lastSuccess) > 2*entry.Interval+feedStaleGrace:
			stale = append(stale, fmt.Sprintf("%s (last success %s, runs every %s)",
				entry.FeedName, state.lastSuccess.UTC().Format(time.RFC3339), entry.Interval))
		}
	}

	var problems []string
	for _, p := range []struct {
		label string
		feeds []string
	}{
		{"feeds with persistent failures", failing},
		{"stale feeds", stale},
		{"feeds that have not completed a run", neverSucceeded},
	} {
		if len(p.feeds) > 0 {
			problems = append(problems, p.label+": "+strings.Join(p.feeds, ", "))
		}
	}
	notes := ""
	if len(paused) > 0 {
		notes += "; paused: " + strings.Join(paused, ", ")
	}
	if len(unconfigured) > 0 {
		notes += "; not configured: " + strings.Join(unconfigured, ", ")
	}
	if len(problems) > 0 {
		return StatusWarn, strings.Join(problems, "; ") + notes, nil
	}
	if c.SchedulerOff {
		return StatusPass, "feed scheduler is off (FEED_SCHEDULER_ENABLED=false), so feed age is not checked" + notes, nil
	}
	return StatusPass, "scheduled feeds are up to date" + notes, nil
}

// configured reports whether the installation has the feed: built in, registered from the
// configuration, or scheduled.
func (c *FeedCheck) configured(name string) bool {
	return ingest.IsKnownFeed(name) || slices.ContainsFunc(c.Schedule, func(entry ingest.FeedScheduleEntry) bool {
		return entry.FeedName == name
	})
}

// ── Security headers ─────────────────────────────────────────────────────────

// SecurityHeadersCheck verifies the server returns required security headers.
type SecurityHeadersCheck struct {
	ServerAddr string // e.g., "http://localhost:8080"
}

// Name implements Check.
func (c *SecurityHeadersCheck) Name() string { return "security_headers" }

// Run implements Check.
func (c *SecurityHeadersCheck) Run(ctx context.Context) (string, string, error) {
	if c.ServerAddr == "" {
		return StatusPass, "server address not configured — skipped (CLI mode)", nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ServerAddr+"/healthz", nil)
	if err != nil {
		return StatusWarn, fmt.Sprintf("could not build request: %v", err), nil
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req) //nolint:gosec // G704: ServerAddr is from app config, not user input
	if err != nil {
		return StatusWarn, fmt.Sprintf("server not reachable: %v", err), nil
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort close on health check response

	var missing []string
	for _, h := range securityheaders.All() {
		if got := resp.Header.Get(h.Name); got != h.Value {
			missing = append(missing, fmt.Sprintf("%s (want %q, got %q)", h.Name, h.Value, got))
		}
	}

	if len(missing) > 0 {
		return StatusFail, fmt.Sprintf("missing or incorrect security headers: %v", missing), nil
	}
	return StatusPass, "all required security headers present", nil
}

// ── SSRF protection ─────────────────────────────────────────────────────────

// ssrfProbeTimeout bounds one probe. A refusal needs no network and is immediate.
const ssrfProbeTimeout = 5 * time.Second

// ssrfProbeAddresses are addresses an outbound request must not reach: the cloud
// metadata endpoint, loopback, and one address of each private range.
var ssrfProbeAddresses = []string{"169.254.169.254", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1"}

// SSRFProtectionCheck asks the webhook delivery client to request private addresses and
// verifies that its guard refuses each one before connecting.
type SSRFProtectionCheck struct {
	// Client is the client to probe. Nil means the one webhook delivery uses, built by
	// notify.BuildSafeClient with Private.
	Client *http.Client
	// Private names the private destinations the operator allows. They are not probed.
	Private notify.PrivateDestinations
}

// Name implements Check.
func (c *SSRFProtectionCheck) Name() string { return "ssrf_protection" }

// Run implements Check.
func (c *SSRFProtectionCheck) Run(ctx context.Context) (string, string, error) {
	client := c.Client
	if client == nil {
		var err error
		if client, err = notify.BuildSafeClient(c.Private); err != nil {
			return StatusFail, fmt.Sprintf("build webhook client: %v", err), nil
		}
	}

	var refused []string
	for _, addr := range ssrfProbeAddresses {
		if c.Private.Allows(addr) {
			continue
		}
		if err := probe(ctx, client, addr); err != nil {
			return StatusFail, fmt.Sprintf("SSRF risk: the webhook client did not refuse %s: %v", addr, err), nil
		}
		refused = append(refused, addr)
	}
	if len(refused) == 0 {
		return StatusWarn, "not verified: every probed private address is an allowed webhook destination", nil
	}
	return StatusPass, "the webhook client refuses private addresses: " + strings.Join(refused, ", "), nil
}

// probe requests addr with client and returns nil if the client's address guard refused it.
func probe(ctx context.Context, client *http.Client, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, ssrfProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		return fmt.Errorf("it answered with status %d", resp.StatusCode)
	}
	if refusal := new(safeurl.AllowedIPError); errors.As(err, &refusal) {
		return nil
	}
	return err
}

// ── CORS configuration ──────────────────────────────────────────────────────

// CORSCheck verifies CORS allowed origins are safe given the auth mode.
type CORSCheck struct {
	AllowedOrigins string
	CookieAuth     bool
}

// Name implements Check.
func (c *CORSCheck) Name() string { return "cors_configuration" }

// Run implements Check.
func (c *CORSCheck) Run(_ context.Context) (string, string, error) {
	if strings.Contains(c.AllowedOrigins, "*") && c.CookieAuth {
		return StatusWarn, "CORS allows wildcard origin with cookie-based auth — credentials may be exposed to any origin", nil
	}
	return StatusPass, "CORS origin configuration is appropriate for auth mode", nil
}

// StandardChecksConfig holds parameters for constructing the standard health check suite.
type StandardChecksConfig struct {
	DB                       *pgxpool.Pool
	ExpectedSchemaVersion    int
	SSOEncryptionKey         string
	SSOEncryptionKeyPrevious string
	JWTSecret                string
	JWTSecretPrevious        string
	SMTPHost                 string
	SMTPPort                 int
	SMTPUsername             string
	CORSAllowedOrigins       string
	CookieAuth               bool
	ServerAddr               string // empty in CLI mode, "http://localhost:{port}" in API mode
	// ConfiguredFeeds schedules the operator's generic feeds and presets. The built-in
	// feeds are always checked.
	ConfiguredFeeds []ingest.FeedScheduleEntry
	// FeedSchedulerOff reports that FEED_SCHEDULER_ENABLED is false, so no feed is due.
	FeedSchedulerOff bool
	// PrivateDestinations are the webhook destinations allowed on private networks.
	PrivateDestinations notify.PrivateDestinations
}

// StandardChecks returns the full suite of health checks configured from the
// given parameters. Used by both CLI and API doctor endpoints.
func StandardChecks(c StandardChecksConfig) []Check {
	// An unset or invalid key gives the zero key, which means none; the sentinel
	// check then reports that decryption failed.
	encKey, err := config.DecodeEncryptionKey(c.SSOEncryptionKey, "SSO_ENCRYPTION_KEY")
	if err != nil {
		encKey = [32]byte{}
	}
	encKeyPrev, err := config.DecodeEncryptionKey(c.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS")
	if err != nil {
		encKeyPrev = [32]byte{}
	}

	smtpHost := c.SMTPHost
	// Default SMTP host is "localhost" — treat as unconfigured unless explicitly
	// set with a real hostname and non-default port or credentials.
	if smtpHost == "localhost" && c.SMTPUsername == "" {
		smtpHost = ""
	}

	return []Check{
		&DBConnectivityCheck{DB: c.DB},
		&MigrationCheck{DB: c.DB, ExpectedVersion: c.ExpectedSchemaVersion},
		&DBRoleCheck{DB: c.DB},
		&RLSCheck{DB: c.DB},
		&EncryptionSentinelCheck{DB: c.DB, Key: encKey, PreviousKey: encKeyPrev},
		&JWTCheck{Secret: c.JWTSecret, PreviousSecret: c.JWTSecretPrevious},
		&SMTPCheck{Host: smtpHost, Port: c.SMTPPort},
		&DiskCheck{},
		&FeedCheck{DB: c.DB, Schedule: append(ingest.BuiltInFeedSchedule(), c.ConfiguredFeeds...), SchedulerOff: c.FeedSchedulerOff},
		&SecurityHeadersCheck{ServerAddr: c.ServerAddr},
		&SSRFProtectionCheck{Private: c.PrivateDestinations},
		&CORSCheck{AllowedOrigins: c.CORSAllowedOrigins, CookieAuth: c.CookieAuth},
	}
}
