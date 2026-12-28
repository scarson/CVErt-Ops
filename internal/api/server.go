// ABOUTME: HTTP server struct, constructor, and handler wiring for CVErt Ops.
// ABOUTME: Holds auth dependencies (store, config, argon2 semaphore) used by handlers.
package api

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/ai"
	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/mcpserver"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/securityheaders"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/web"
)

// ServerDeps holds optional dependencies injected at construction time.
// All fields are optional (nil/zero means "not configured").
type ServerDeps struct {
	AlertCache            *alert.RuleCache
	AlertEvaluator        *alert.Evaluator
	LLM                   ai.LLMClient
	AuditWriter           *audit.Writer
	EventWriter           *secure.EventWriter
	ConfigHolder          *config.Holder
	ApplyReload           func()                     // passes reloaded settings on after a successful config reload
	ConfiguredFeeds       []ingest.FeedScheduleEntry // schedule of the generic feeds and presets, for the doctor
	ExpectedSchemaVersion int
	VersionInfo           VersionInfo
	// OrgRateLimitClock is the time source of the API rate limiters of the org routes and the global CVE routes;
	// nil means the real clock. A test holds it still so no bucket refills.
	OrgRateLimitClock func() time.Time
	// MCPLogger receives the MCP endpoint's identity errors and its tools' access-log lines;
	// nil means slog.Default(). A test passes one to capture what it provokes.
	MCPLogger *slog.Logger
	// DNSResolver looks up the TXT records that prove ownership of SSO email domains; nil means
	// net.DefaultResolver. A test passes one that asks its own DNS server.
	DNSResolver *net.Resolver
}

// Server holds the dependencies for the HTTP layer.
type Server struct {
	store                 *store.Store
	cfg                   *config.Config
	argon2Sem             chan struct{}
	checkSem              chan struct{} // slots for concurrent version checks
	dryRunSem             chan struct{} // server-wide slots for concurrent alert-rule dry-runs, all orgs together
	abandonedAICallSem    chan struct{} // server-wide slots for LLM calls that go on after their client has gone
	checkLimits           check.Limits  // per-item and per-advisory version check limits
	rateLimiter           *ipRateLimiter
	dbscIPLimiter         *ipRateLimiter             // per client IP, both DBSC endpoints
	dbscSessionLimiter    *ipRateLimiter             // per DBSC session identifier and client IP, the refresh endpoint
	ghOAuth               *oauth2.Config             // nil when GitHub OAuth is not configured
	ghAPIBaseURL          string                     // GitHub REST API base URL; overridable in tests
	googleOIDC            *oidc.Provider             // nil when Google OIDC is not configured
	googleOAuth           *oauth2.Config             // nil when Google OIDC is not configured
	orgRL                 *orgRateLimiter            // per-org API rate limiter
	corpusRL              *orgRateLimiter            // rate limiter of the global CVE routes, by org for keys and by user for sessions
	createOrgRL           *orgRateLimiter            // rate limiter of creating orgs, by user
	scimRL                *scimRateLimiter           // per-org SCIM rate limiter (separate from API)
	tierCache             *tierCache                 // short-lived cache for org tier + overrides
	oidcProviders         oidcProviderCache          // issuer URL → *oidc.Provider; lazy-loaded per SSO connection
	ssoPrivateDests       notify.PrivateDestinations // SSO identity provider hosts allowed on private networks
	dnsResolver           *net.Resolver              // looks up the TXT records of SSO email domains
	ssoClient             *http.Client               // SSRF-safe client for every SSO request: discovery, keys, code exchange
	alertCache            *alert.RuleCache           // nil when alert evaluation is not configured
	alertEvaluator        *alert.Evaluator           // nil when alert evaluation is not configured
	llm                   ai.LLMClient               // nil when AI features are not configured
	auditWriter           *audit.Writer              // nil when audit logging is not configured
	privateDests          notify.PrivateDestinations // webhook hosts allowed on private networks
	providerClient        *http.Client               // client for every request to GitHub and Google
	trustedProxies        []string                   // TRUSTED_PROXIES CIDRs whose X-Forwarded-For is honoured
	eventWriter           *secure.EventWriter        // security event recording; nil records none
	lockout               *lockoutManager            // brute-force login protection
	configHolder          *config.Holder             // hot-reloadable config for admin reload endpoint
	applyReload           func()                     // passes reloaded settings on after a successful config reload
	configuredFeeds       []ingest.FeedScheduleEntry // schedule of the generic feeds and presets, for the doctor
	expectedSchemaVersion int                        // migration version for /readyz check
	versionInfo           VersionInfo                // build metadata for /admin/version
	healthChecks          []func() bool              // extra readiness checks (e.g., delivery worker)
	humaAPI               huma.API                   // production huma API instance for spec merging
	rootRouter            *chi.Mux                   // router Handler returns; the API key scope check matches routes against it
	dbscDeadline          time.Duration              // bounds the work of one DBSC request; dbscRequestDeadline outside tests
	mcpLogger             *slog.Logger               // the MCP endpoint's logger; nil means slog.Default()
	mcpCatalog            *mcpserver.Catalog         // the MCP tools, built once with the configured write tools
	writeTimeout          time.Duration              // how long a client may take to read a response, from its first byte
	background            backgroundWork             // work that outlives its request; Close waits for it
}

// ssoMaxResponseBytes caps one SSO response body (a discovery document, a key
// set or a token response), as for GitHub and Google.
const ssoMaxResponseBytes = providerMaxResponseBytes

// NewServer creates a Server. Returns an error if Google OIDC initialization fails.
// If cfg.GoogleClientID is empty, Google OIDC is skipped.
func NewServer(s *store.Store, cfg *config.Config, deps ServerDeps) (*Server, error) {
	privateDests, err := notify.ParsePrivateDestinations(cfg.WebhookPrivateHosts, cfg.WebhookPrivateCIDRs, cfg.WebhookPrivatePorts)
	if err != nil {
		return nil, fmt.Errorf("webhook private destinations: %w", err)
	}
	ssoPrivateDests, err := notify.ParseSSOPrivateDestinations(cfg.SSOPrivateHosts, cfg.SSOPrivateCIDRs, cfg.SSOPrivatePorts)
	if err != nil {
		return nil, fmt.Errorf("SSO private destinations: %w", err)
	}
	ssoClient, err := notify.BuildSafeClient(ssoPrivateDests)
	if err != nil {
		return nil, fmt.Errorf("SSO HTTP client: %w", err)
	}
	// go-oidc reads discovery documents and key sets whole (io.ReadAll), so the
	// client caps every SSO response body.
	ssoClient.Transport = notify.LimitResponseBody(ssoClient.Transport, ssoMaxResponseBytes)
	trustedProxies, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	// The MCP tool catalog is built, and MCP_WRITE_TOOLS judged, whether or not the endpoint
	// is enabled, before any goroutine below starts: a name that is not a write tool is a
	// startup error.
	mcpLogger := deps.MCPLogger
	if mcpLogger == nil {
		mcpLogger = slog.Default()
	}
	mcpCatalog, err := mcpserver.NewCatalog(mcpserver.Deployment{
		WriteTools: cfg.MCPWriteTools,
		WebBaseURL: mcpWebBaseURL(cfg),
		Version:    versionOrDev(deps.VersionInfo),
		Logger:     mcpLogger,
	})
	if err != nil {
		return nil, fmt.Errorf("MCP_WRITE_TOOLS: %w", err)
	}
	sem := make(chan struct{}, cfg.Argon2MaxConcurrent)
	evictTTL := cfg.RateLimitEvictTTL
	if evictTTL == 0 {
		evictTTL = 15 * time.Minute
	}
	// 10 requests per minute, burst of 10.
	rl := newIPRateLimiter(rate.Limit(10.0/60), 10, evictTTL)
	orgClock := time.Now
	if deps.OrgRateLimitClock != nil {
		orgClock = deps.OrgRateLimitClock
	}
	orgRL := newOrgRateLimiter(orgClock, evictTTL)
	corpusRL := newOrgRateLimiter(orgClock, evictTTL)
	tc := newTierCache(time.Now, 30*time.Second, 5*time.Minute)
	lockoutThreshold := cfg.LockoutThreshold
	if lockoutThreshold == 0 {
		lockoutThreshold = 5
	}
	lockoutDuration := cfg.LockoutDuration
	if lockoutDuration == 0 {
		lockoutDuration = 15 * time.Minute
	}
	srv := &Server{
		store:                 s,
		cfg:                   cfg,
		argon2Sem:             sem,
		checkSem:              make(chan struct{}, maxConcurrentChecks),
		dryRunSem:             make(chan struct{}, maxConcurrentDryRuns),
		abandonedAICallSem:    make(chan struct{}, maxAbandonedAICalls),
		checkLimits:           check.DefaultLimits,
		rateLimiter:           rl,
		dbscIPLimiter:         newIPRateLimiter(dbscIPRate, dbscIPBurst, evictTTL),
		dbscSessionLimiter:    newIPRateLimiter(rate.Every(dbscSessionInterval), dbscSessionBurst, evictTTL),
		orgRL:                 orgRL,
		corpusRL:              corpusRL,
		createOrgRL:           newOrgRateLimiter(orgClock, max(evictTTL, createOrgRefill)),
		tierCache:             tc,
		ghAPIBaseURL:          "https://api.github.com",
		eventWriter:           deps.EventWriter,
		lockout:               newLockoutManager(s, lockoutThreshold, lockoutDuration),
		alertCache:            deps.AlertCache,
		alertEvaluator:        deps.AlertEvaluator,
		llm:                   deps.LLM,
		auditWriter:           deps.AuditWriter,
		privateDests:          privateDests,
		ssoPrivateDests:       ssoPrivateDests,
		dnsResolver:           cmp.Or(deps.DNSResolver, net.DefaultResolver),
		ssoClient:             ssoClient,
		providerClient:        newProviderClient(),
		trustedProxies:        trustedProxies,
		configHolder:          deps.ConfigHolder,
		applyReload:           deps.ApplyReload,
		configuredFeeds:       deps.ConfiguredFeeds,
		expectedSchemaVersion: deps.ExpectedSchemaVersion,
		versionInfo:           deps.VersionInfo,
		dbscDeadline:          dbscRequestDeadline,
		mcpLogger:             deps.MCPLogger,
		mcpCatalog:            mcpCatalog,
		writeTimeout:          responseWriteTimeout,
		background:            backgroundWork{stopTimeout: backgroundStopTimeout},
	}

	// ── GitHub OAuth (optional) ───────────────────────────────────────────────
	if cfg.GitHubClientID != "" {
		srv.ghOAuth = &oauth2.Config{
			ClientID:     cfg.GitHubClientID,
			ClientSecret: cfg.GitHubClientSecret,
			RedirectURL:  cfg.ExternalURL + gitHubCallbackPath,
			Endpoint:     github.Endpoint,
			Scopes:       []string{"user:email"}, // REQUIRED per PLAN.md §7.2
		}
	}

	// ── Google OIDC (optional) ────────────────────────────────────────────────
	if cfg.GoogleClientID != "" {
		// The provider keeps the client of this context for its key fetches.
		ctx := srv.providerContext(context.Background())
		var (
			googleProvider *oidc.Provider
			googleErr      error
		)
		for attempt := 1; attempt <= 5; attempt++ {
			googleProvider, googleErr = oidc.NewProvider(ctx, "https://accounts.google.com")
			if googleErr == nil {
				break
			}
			slog.Warn("google oidc: provider init failed, retrying", "attempt", attempt, "err", oidcError(googleErr))
			time.Sleep(time.Duration(attempt) * time.Second)
		}
		if googleErr != nil {
			return nil, fmt.Errorf("google oidc provider: %w", oidcError(googleErr))
		}
		srv.googleOIDC = googleProvider
		srv.googleOAuth = &oauth2.Config{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  cfg.ExternalURL + googleCallbackPath,
			Endpoint:     googleProvider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		}
	}

	return srv, nil
}

// Close releases resources held by the server (e.g., the rate limiter cleanup goroutine).
// It waits for background work in flight, up to a bound, so close the database after it.
func (srv *Server) Close() {
	if srv.rateLimiter != nil {
		srv.rateLimiter.Stop()
	}
	if srv.dbscIPLimiter != nil {
		srv.dbscIPLimiter.Stop()
	}
	if srv.dbscSessionLimiter != nil {
		srv.dbscSessionLimiter.Stop()
	}
	if srv.orgRL != nil {
		srv.orgRL.Stop()
	}
	if srv.corpusRL != nil {
		srv.corpusRL.Stop()
	}
	if srv.createOrgRL != nil {
		srv.createOrgRL.Stop()
	}
	if srv.scimRL != nil {
		srv.scimRL.Stop()
	}
	if srv.tierCache != nil {
		srv.tierCache.Stop()
	}
	if !srv.background.stop(srv.background.stopTimeout) {
		slog.Warn("server close: timed out waiting for background work")
	}
	if srv.eventWriter != nil {
		srv.eventWriter.Stop()
	}
}

// Handler builds and returns the http.Handler.
// Call it once per Server: each call builds a new router and replaces srv.rootRouter,
// and the API key scope check matches routes against the router the latest call built.
func (srv *Server) Handler() http.Handler {
	var db *pgxpool.Pool
	if srv.store != nil {
		db = srv.store.Pool()
	}
	r := chi.NewRouter()
	// Find reads the routing tree at request time, so routes registered below are visible.
	srv.rootRouter = r

	// ── Security headers (PLAN.md §18.3) ─────────────────────────────────────
	// Must be first so they appear on every response including errors.
	// Set before the next handler runs, so a handler that sets its own value
	// replaces it: huma's documentation page sets its own Content-Security-Policy.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, h := range securityheaders.All() {
				w.Header().Set(h.Name, h.Value)
			}
			next.ServeHTTP(w, r)
		})
	})

	// ── Request and response limits ───────────────────────────────────────────
	// Ahead of every middleware that can answer a request, CORS included.
	// 1 MB global body limit — protect against OOM from large request bodies
	// (PLAN.md §18.3 "HTTP request body size limit").
	r.Use(middleware.RequestSize(1 << 20))
	// A client that does not read its response is cut off (PLAN.md §18.3).
	r.Use(writeDeadline(srv.writeTimeout))

	// ── CORS (after security headers, after the limits) ───────────────────────
	if corsHandler := srv.corsMiddleware(); corsHandler != nil {
		r.Use(corsHandler)
	}

	// ── Standard chi middleware ───────────────────────────────────────────────
	// A supplied request ID that holds a credential or is unfit for the log is discarded before chi adopts it.
	r.Use(filterRequestID)
	r.Use(middleware.RequestID)
	r.Use(echoRequestID)
	r.Use(clientIPMiddleware(srv.trustedProxies))
	r.Use(contextLoggerMiddleware)
	r.Use(middleware.Recoverer)
	// Tells the MCP endpoint's in-process transport of a panic after a committed status,
	// which Recoverer cannot answer with a 500. It must come right after Recoverer.
	r.Use(markInnerDispatchPanic)

	// ── Infrastructure endpoints ──────────────────────────────────────────────
	r.Get("/healthz", healthzHandler())
	r.Get("/readyz", readyzHandler(db, srv.expectedSchemaVersion, srv.healthChecks...))

	// ── API v1 sub-router with huma (OpenAPI 3.1) ────────────────────────────
	apiRouter := chi.NewRouter()
	// HTTP metrics middleware on the sub-router so RoutePattern() is populated.
	apiRouter.Use(httpMetricsMiddleware(metrics.HTTPRequestsTotal, metrics.HTTPRequestDuration))
	// The MCP endpoint's Origin and cookie refusals, ahead of the CSRF check.
	apiRouter.Use(srv.mcpGuard)
	// CSRF protection: cookie-authenticated state-changing requests must include
	// X-Requested-By: CVErt-Ops. Bearer-token requests and safe methods are exempt.
	apiRouter.Use(csrfProtect)
	apiRouter.Use(noCacheMiddleware)
	apiRouter.Use(rejectMalformedQuery)
	apiRouter.Use(rejectUnstorableText)
	apiRouter.Use(rejectAPIKeyQueryParams)
	api := humachi.New(apiRouter, newHumaConfig())
	api.UseMiddleware(refuseNullCharacter(api))
	srv.humaAPI = api
	registerAuthRoutes(api, srv)
	registerMFARoutes(api, srv)
	registerCVERoutes(api, srv)

	// Chi-backed routes below are declared separately for the served spec.
	specOnlyAPI := newSpecOnlyAPI()
	registerAllSpecOps(specOnlyAPI)
	mergeSpecPaths(api, specOnlyAPI)
	applyOperationSecurity(api)
	applyErrorResponses(api)

	// ── Agent guide (public, with only the middleware the OpenAPI document has) ──
	apiRouter.Get("/agents.md", agentGuideHandler)

	// ── SSO discovery (public, no auth, rate limited by IP) ─────────────────────
	apiRouter.With(srv.authRateLimit()).Post("/auth/discover", srv.discoverHandler)

	// ── OAuth routes (chi, not huma — these are redirects, not JSON API calls) ─
	apiRouter.With(srv.authRateLimit(), srv.signInErrorPage).Get("/auth/oauth/github", srv.githubInitHandler)
	apiRouter.With(srv.authRateLimit(), srv.signInErrorPage).Get("/auth/oauth/github/callback", srv.githubCallbackHandler)
	apiRouter.With(srv.authRateLimit(), srv.signInErrorPage).Get("/auth/oauth/google", srv.googleInitHandler)
	apiRouter.With(srv.authRateLimit(), srv.signInErrorPage).Get("/auth/oauth/google/callback", srv.googleCallbackHandler)

	// ── Generic OIDC SSO routes ─────────────────────────────────────────────
	apiRouter.With(srv.authRateLimit(), srv.signInErrorPage).Get("/auth/oidc/{connection_id}/login", srv.oidcLoginHandler)
	apiRouter.With(srv.authRateLimit(), srv.signInErrorPage).Get("/auth/oidc/{org_id}/callback", srv.oidcCallbackHandler)
	apiRouter.With(srv.authRateLimit(), srv.ssoLinkErrorPage).Get("/auth/oidc/{org_id}/link-callback", srv.oidcLinkCallbackHandler)

	// ── DBSC (chi, not huma — Chrome acts on the status codes) ───────────────
	// No authRateLimit wrapper: the handlers rate-limit after their
	// Sec-Fetch-Site check, with the 429 Chrome treats as temporary. csrfProtect
	// exempts both paths. Each response is counted in cvertops_dbsc_requests_total.
	apiRouter.Post("/auth/dbsc/register", countDBSCRequests("register", srv.dbscRegisterHandler))
	apiRouter.Post("/auth/dbsc/refresh", countDBSCRequests("refresh", srv.dbscRefreshHandler))

	// ── Credential self-description (API key or session) ────────────────────
	apiRouter.With(srv.RequireAuthenticated()).Get("/whoami", srv.whoamiHandler)

	// ── MCP endpoint (API keys only; authenticates itself, bearer only) ─────
	if srv.cfg.MCPEnabled {
		apiRouter.Post("/mcp", newMCPEndpoint(srv, r, r, srv.lookupAPIKeyIdentity).ServeHTTP)
	}

	// ── Admin routes (authenticated + site admin, not org-scoped) ───────────
	apiRouter.Route("/admin", func(r chi.Router) {
		r.Use(srv.RequireAuthenticated())
		r.Use(srv.RequireSiteAdmin())
		r.Get("/feeds", srv.listFeedsHandler)
		r.Post("/feeds/{feed}/run", srv.triggerFeedHandler)
		r.Post("/feeds/{feed}/pause", srv.pauseFeedHandler)
		r.Post("/feeds/{feed}/resume", srv.resumeFeedHandler)
		r.Get("/feeds/{feed}/logs", srv.feedLogsHandler)
		r.Get("/version", srv.versionHandler)
		r.Get("/doctor", srv.doctorHandler)

		// Org management.
		r.Get("/orgs", srv.adminListOrgsHandler)
		r.Patch("/orgs/{org_id}", srv.adminPatchOrgHandler)
		r.Get("/orgs/{org_id}/usage", srv.adminOrgUsageHandler)

		// User management.
		r.Get("/users", srv.adminListUsersHandler)
		r.Post("/users/{user_id}/disable", srv.adminDisableUserHandler)
		r.Post("/users/{user_id}/enable", srv.adminEnableUserHandler)
		r.Post("/users/{user_id}/unlock", srv.adminUnlockUserHandler)
		r.Post("/users/{user_id}/reset-password", srv.adminResetPasswordHandler)

		// Delivery management.
		r.Get("/deliveries", srv.adminListDeliveriesHandler)
		r.Post("/deliveries/{id}/retry", srv.adminRetryDeliveryHandler)
		r.Post("/deliveries/retry-failed", srv.adminBulkRetryDeliveriesHandler)

		// System management.
		r.Post("/reindex", srv.adminReindexHandler)
		r.Post("/reload-config", srv.adminReloadConfigHandler)
		r.Get("/config", srv.adminConfigHandler)
		r.Get("/audit-log", srv.adminAuditLogHandler)
		r.Get("/security-events", srv.adminSecurityEventsHandler)
	})

	// ── Org management routes (chi, not huma, for per-group RBAC middleware) ──
	apiRouter.Route("/orgs", func(r chi.Router) {
		r.Use(srv.RequireAuthenticated())
		r.Post("/", srv.createOrgHandler)

		r.Route("/{org_id}", func(r chi.Router) {
			r.Use(srv.RequireOrgRole(RoleViewer))
			r.Use(srv.tierMiddleware)
			r.Use(srv.orgRateLimitMiddleware)
			r.Get("/", srv.getOrgHandler)
			r.Get("/tier", srv.getOrgTierHandler)
			r.With(srv.RequireOrgRole(RoleAdmin)).Patch("/", srv.updateOrgHandler)
			r.With(srv.RequireOrgRole(RoleOwner)).Patch("/mfa-settings", srv.adminUpdateOrgMFASettingsHandler)

			// Member management
			r.Route("/members", func(r chi.Router) {
				r.Get("/", srv.listMembersHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Patch("/{user_id}", srv.updateMemberRoleHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Delete("/{user_id}", srv.removeMemberHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/{user_id}/reset-mfa", srv.adminResetMFAHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/{user_id}/force-password-reset", srv.adminForcePasswordResetHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/{user_id}/require-mfa", srv.adminRequireMFAHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Delete("/{user_id}/require-mfa", srv.adminUnrequireMFAHandler)
			})

			// Invitation management
			r.Route("/invitations", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/", srv.createInvitationHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Get("/", srv.listInvitationsHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Delete("/{id}", srv.cancelInvitationHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/{id}/resend", srv.resendInvitationHandler)
			})

			// API key management
			r.Route("/api-keys", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleMember)).Post("/", srv.createAPIKeyHandler)
				r.Get("/", srv.listAPIKeysHandler)
				r.Delete("/{id}", srv.revokeAPIKeyHandler)
			})

			// Watchlist management
			r.Route("/watchlists", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listWatchlistsHandler)
				r.With(srv.RequireOrgRole(RoleMember)).Post("/", srv.createWatchlistHandler)
				r.Route("/{id}", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.getWatchlistHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Patch("/", srv.updateWatchlistHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Delete("/", srv.deleteWatchlistHandler)
					r.Route("/items", func(r chi.Router) {
						r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listWatchlistItemsHandler)
						r.With(srv.RequireOrgRole(RoleMember)).Post("/", srv.createWatchlistItemHandler)
						r.With(srv.RequireOrgRole(RoleMember)).Put("/", srv.replaceWatchlistItemsHandler)
						r.With(srv.RequireOrgRole(RoleMember)).Delete("/{item_id}", srv.deleteWatchlistItemHandler)
					})
					r.With(srv.RequireOrgRole(RoleMember)).Put("/cve-items", srv.replaceWatchlistCVEItemsHandler)
				})
			})

			// Notification channel management
			r.Route("/channels", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listChannelsHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/", srv.createChannelHandler)
				r.Route("/{id}", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.getChannelHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Patch("/", srv.patchChannelHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Delete("/", srv.deleteChannelHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Post("/rotate-secret", srv.rotateSecretHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Post("/clear-secondary", srv.clearSecondarySecretHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Post("/test", srv.testChannelHandler)
				})
			})

			// Alert event listing
			r.With(srv.RequireOrgRole(RoleViewer)).Get("/alert-events", srv.listAlertEventsHandler)

			// SSO connection management (enterprise only, owner only)
			r.Route("/sso", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleOwner)).Post("/", srv.createSSOHandler)
				r.With(srv.RequireOrgRole(RoleOwner)).Get("/", srv.getSSOHandler)
				r.With(srv.RequireOrgRole(RoleOwner)).Patch("/", srv.patchSSOHandler)
				r.With(srv.RequireOrgRole(RoleOwner)).Delete("/", srv.deleteSSOHandler)
				r.With(srv.RequireOrgRole(RoleOwner)).Put("/domains", srv.putSSODomainsHandler)
				r.With(srv.RequireOrgRole(RoleOwner)).Post("/domains/{domain}/verify", srv.verifySSODomainHandler)
				r.With(srv.RequireOrgRole(RoleMember)).Get("/link", srv.getSSOLinkHandler)
				r.With(srv.RequireOrgRole(RoleMember)).Post("/link", srv.startSSOLinkHandler)

				// SCIM config admin endpoints (enterprise only)
				r.Route("/scim", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleOwner)).Post("/", srv.createSCIMConfigHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Get("/", srv.getSCIMConfigHandler)
					r.With(srv.RequireOrgRole(RoleOwner)).Patch("/", srv.patchSCIMConfigHandler)
					r.With(srv.RequireOrgRole(RoleOwner)).Delete("/", srv.deleteSCIMConfigHandler)
					r.With(srv.RequireOrgRole(RoleOwner)).Post("/rotate-token", srv.rotateSCIMTokenHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Get("/groups", srv.listSCIMGroupsHandler)
					r.Route("/groups/{id}/mapping", func(r chi.Router) {
						r.With(srv.RequireOrgRole(RoleAdmin)).Patch("/", srv.patchSCIMGroupMappingHandler)
					})
				})
			})

			// Audit log (enterprise only, admin+)
			r.With(srv.RequireOrgRole(RoleAdmin)).Get("/audit-log", srv.listAuditLogHandler)

			// Delivery history
			r.Route("/deliveries", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listDeliveriesHandler)
				r.Route("/{id}", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.getDeliveryHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Post("/replay", srv.replayDeliveryHandler)
				})
			})

			// Alert rule management
			r.Route("/alert-rules", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listAlertRulesHandler)
				r.With(srv.RequireOrgRole(RoleMember)).Post("/", srv.createAlertRuleHandler)
				r.With(srv.RequireOrgRole(RoleViewer)).Post("/validate", srv.validateAlertRuleHandler)
				// chi matches a static segment before the {id} pattern, so "dry-run" is
				// never read as a rule ID (TestDryRun_RouteOrder).
				r.With(srv.RequireOrgRole(RoleViewer)).Post("/dry-run", srv.dryRunUnsavedRuleHandler)
				r.Route("/{id}", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.getAlertRuleHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Patch("/", srv.updateAlertRuleHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Delete("/", srv.deleteAlertRuleHandler)
					r.With(srv.RequireOrgRole(RoleViewer)).Post("/dry-run", srv.dryRunHandler)
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/channels", srv.listRuleChannelsHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Put("/channels/{channel_id}", srv.bindRuleChannelHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Delete("/channels/{channel_id}", srv.unbindRuleChannelHandler)
				})
			})

			// Scheduled digest reports
			r.Route("/reports", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listReportsHandler)
				r.With(srv.RequireOrgRole(RoleMember)).Post("/", srv.createReportHandler)
				r.Route("/{id}", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.getReportHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Patch("/", srv.patchReportHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Delete("/", srv.deleteReportHandler)
					r.Route("/channels", func(r chi.Router) {
						r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listReportChannelsHandler)
						r.With(srv.RequireOrgRole(RoleMember)).Put("/{channel_id}", srv.bindChannelToReportHandler)
						r.With(srv.RequireOrgRole(RoleMember)).Delete("/{channel_id}", srv.unbindChannelFromReportHandler)
					})
				})
			})

			// Inbound webhook for custom feed data ingestion (member+)
			r.With(srv.RequireOrgRole(RoleMember)).Post("/ingest", srv.ingestHandler)

			// Version check of listed components against the global CVE corpus (viewer+)
			r.With(srv.RequireOrgRole(RoleViewer)).Post("/check", srv.checkComponentsHandler)

			// AI-powered search and summarization (viewer+ per PLAN.md §7.3)
			r.Route("/ai", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Post("/nl-search", srv.nlSearchHandler)
				r.With(srv.RequireOrgRole(RoleViewer)).Post("/summarize/{cve_id}", srv.summarizeHandler)
			})

			// Saved searches (viewer can list/get/execute; member+ to create/patch/delete)
			r.Route("/saved-searches", func(r chi.Router) {
				r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.listSavedSearchesHandler)
				r.With(srv.RequireOrgRole(RoleMember)).Post("/", srv.createSavedSearchHandler)
				r.Route("/{id}", func(r chi.Router) {
					r.With(srv.RequireOrgRole(RoleViewer)).Get("/", srv.getSavedSearchHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Patch("/", srv.patchSavedSearchHandler)
					r.With(srv.RequireOrgRole(RoleMember)).Delete("/", srv.deleteSavedSearchHandler)
					r.With(srv.RequireOrgRole(RoleViewer)).Post("/execute", srv.executeSavedSearchHandler)
				})
			})

			// Group management
			r.Route("/groups", func(r chi.Router) {
				r.Get("/", srv.listGroupsHandler)
				r.With(srv.RequireOrgRole(RoleAdmin)).Post("/", srv.createGroupHandler)
				r.Route("/{group_id}", func(r chi.Router) {
					r.Get("/", srv.getGroupHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Patch("/", srv.updateGroupHandler)
					r.With(srv.RequireOrgRole(RoleAdmin)).Delete("/", srv.deleteGroupHandler)
					r.Route("/members", func(r chi.Router) {
						r.Get("/", srv.listGroupMembersHandler)
						r.With(srv.RequireOrgRole(RoleAdmin)).Post("/", srv.addGroupMemberHandler)
						r.With(srv.RequireOrgRole(RoleAdmin)).Delete("/{user_id}", srv.removeGroupMemberHandler)
					})
				})
			})
		})
	})

	// ── SCIM v2 endpoints (chi, separate auth — machine-to-machine) ─────────
	apiRouter.Route("/orgs/{org_id}/scim/v2", func(r chi.Router) {
		r.Use(srv.requireSCIMAuth)
		r.Use(srv.scimRateLimit())

		// Discovery
		r.Get("/ServiceProviderConfig", srv.scimServiceProviderConfig)
		r.Get("/Schemas", srv.scimSchemas)
		r.Get("/ResourceTypes", srv.scimResourceTypes)

		// Users
		r.Post("/Users", srv.scimCreateUser)
		r.Get("/Users", srv.scimListUsers)
		r.Get("/Users/{id}", srv.scimGetUser)
		r.Put("/Users/{id}", srv.scimReplaceUser)
		r.Patch("/Users/{id}", srv.scimPatchUser)
		r.Delete("/Users/{id}", srv.scimDeleteUser)

		// Groups
		r.Post("/Groups", srv.scimCreateGroup)
		r.Get("/Groups", srv.scimListGroups)
		r.Get("/Groups/{id}", srv.scimGetGroup)
		r.Put("/Groups/{id}", srv.scimReplaceGroup)
		r.Patch("/Groups/{id}", srv.scimPatchGroup)
		r.Delete("/Groups/{id}", srv.scimDeleteGroup)
	})

	r.Mount("/api/v1", apiRouter)

	// ── SPA fallback (serves embedded frontend) ─────────────────────────────
	if frontendFS, err := web.Assets(); err == nil {
		r.Handle("/*", newSPAHandler(frontendFS))
	}

	return r
}

// AddHealthCheck registers an extra readiness check for the /readyz endpoint.
// Must be called before Handler() — not safe for concurrent use.
func (srv *Server) AddHealthCheck(check func() bool) {
	srv.healthChecks = append(srv.healthChecks, check)
}

// auditLog records an audit entry if the audit writer is configured.
// Extracts actor context, including the acting API key, from the request.
// Nil-safe: no-op if writer is nil.
func (srv *Server) auditLog(r *http.Request, entry audit.Entry) {
	if srv.auditWriter == nil {
		return
	}
	if entry.ActorID == nil {
		if uid, ok := r.Context().Value(ctxUserID).(uuid.UUID); ok {
			entry.ActorID = &uid
		}
	}
	if entry.APIKeyID == nil {
		if keyID, ok := r.Context().Value(ctxAPIKeyID).(uuid.UUID); ok {
			entry.APIKeyID = &keyID
		}
	}
	srv.auditWriter.Log(r.Context(), entry)
}

// acquireArgon2 tries to acquire the argon2 semaphore. Returns false if all
// slots are in use — the caller should return 503 immediately (do NOT block).
func (srv *Server) acquireArgon2() bool {
	select {
	case srv.argon2Sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (srv *Server) releaseArgon2() { <-srv.argon2Sem }

// healthzHandler returns a liveness probe handler. No external dependencies
// are checked — if the process can respond, it's alive. Kubernetes uses this
// to decide whether to restart the pod.
func healthzHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
	}
}
