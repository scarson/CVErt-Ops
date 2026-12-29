// ABOUTME: CVErt Ops server binary with cobra subcommands: serve, worker, migrate, import-bulk.
// ABOUTME: Single static binary combining HTTP server, worker pool, and database migrations.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	// Embeds the IANA timezone database in the binary so that
	// time.LoadLocation works inside distroless containers that have no
	// /usr/share/zoneinfo (PLAN.md §18.3).
	_ "time/tzdata"

	"github.com/golang-migrate/migrate/v4"
	migratepg "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/scarson/cvert-ops/internal/ai"
	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/api"
	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/feed/generic"
	"github.com/scarson/cvert-ops/internal/ingest"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/worker"
	"github.com/scarson/cvert-ops/migrations"
)

// Build metadata — set via ldflags at compile time:
//
//	go build -ldflags "-X main.version=v1.0.0 -X main.commit=abc123 -X main.buildTime=2026-03-10T00:00:00Z"
var (
	version   = "dev"
	commit    = "unknown"
	buildTime = "unknown"
)

func main() {
	root := &cobra.Command{
		Use:   "cvert-ops",
		Short: "CVErt Ops — vulnerability intelligence and alerting",
		// Silence default error printing; we print it ourselves with slog.
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	root.AddCommand(
		serveCmd(),
		workerCmd(),
		migrateCmd(),
		importBulkCmd(),
		quotaCmd(),
		validateFeedsCmd(),
		doctorCmd(),
		rotateEncryptionKeyCmd(),
	)

	if err := root.Execute(); err != nil {
		slog.Error("command failed", "error", err)
		os.Exit(1)
	}
}

// ── serve ─────────────────────────────────────────────────────────────────────

func serveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP server and embedded worker pool",
		RunE:  runServe,
	}
	cmd.Flags().Bool("skip-auto-migrate", false, "Skip automatic database migrations on startup")
	return cmd
}

func runServe(cmd *cobra.Command, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}

	logger := newLogger(cfg, os.Stderr)
	slog.SetDefault(logger)
	if !cfg.SSODomainVerification && !cfg.IsDevelopment() {
		slog.Warn("SSO_DOMAIN_VERIFICATION is false: SSO discovery uses email domains whose ownership nobody proved; set it to true outside of tests")
	}

	ctx, stop := shutdownContext(cmd.Context())
	defer stop()

	db, err := newPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer closePool(db)
	st := store.New(db)

	// Hot-reloadable config holder — seeded from startup config, updated by
	// SIGHUP or admin API. Passed to components that need live secret rotation.
	configHolder := config.NewHolder(config.LoadFromConfig(cfg))

	eventWriter := secure.NewEventWriter(st)
	defer eventWriter.Stop()
	configureSyslog(eventWriter, configHolder.Load())
	applyReload := reloadApplier(configHolder, eventWriter)

	// SIGHUP handler for config hot-reload (Unix only).
	// This is a SEPARATE signal handler — do NOT add SIGHUP to the shutdownContext above.
	// Registered before the migration, which the signal would otherwise cut off.
	stopSIGHUP := config.StartSIGHUPHandler(configHolder, cfg.SecretsFile, applyReload)
	defer stopSIGHUP()

	// Auto-migrate: run pending migrations before starting the server.
	// Skippable for operators who run migrations via a separate init container.
	skipMigrate, _ := cmd.Flags().GetBool("skip-auto-migrate")
	if !skipMigrate {
		slog.Info("auto-migrate: running pending migrations")
		if err := autoMigrate(ctx, cfg); err != nil {
			return fmt.Errorf("auto-migrate: %w", err)
		}
	} else {
		slog.Info("auto-migrate: skipped (--skip-auto-migrate)")
	}

	if err := ensureStartupEncryptionSentinel(ctx, st, cfg); err != nil {
		return err
	}

	// Register DB pool metrics collector so Prometheus can scrape pool utilization.
	prometheus.MustRegister(metrics.NewDBPoolCollector(poolStatter{db}))

	// Start embedded worker pool. Runs until ctx is cancelled, at which point
	// in-flight jobs complete and the goroutines exit. The goroutine is
	// intentionally fire-and-forget here; the pool drains on ctx cancellation
	// which happens before or alongside HTTP server shutdown.
	genericConfigs := loadGenericFeeds(cfg)

	// Wire alert evaluation dependencies. The cache and evaluator are used by
	// the dry-run endpoint, realtime feed evaluation, and batch/EPSS/activation workers.
	alertCache := alert.NewRuleCache()
	alertDB := stdlib.OpenDBFromPool(db)
	defer alertDB.Close() //nolint:errcheck // best-effort cleanup on shutdown
	alertEval := alert.New(alertDB, st, alertCache, slog.Default(), cfg.DBLongStatementTimeoutMS)

	feedClient, err := feed.BuildFeedClient(5*time.Minute, 0)
	if err != nil {
		slog.Error("build feed client", "error", err)
		os.Exit(1)
	}
	workerPool := worker.New(st)
	if len(genericConfigs) > 0 {
		factory := generic.AdapterFactory(genericConfigs)
		workerPool.Register("feed_ingest", ingest.HandlerWithFactoryAndAlerts(st, feedClient, merge.Ingest, factory, alertEval))
	} else {
		workerPool.Register("feed_ingest", ingest.HandlerWithAlerts(st, feedClient, merge.Ingest, alertEval))
	}
	epssClient, err := feed.BuildFeedClient(300*time.Second, 0) // EPSS downloads ~15MB gzip; allow generous timeout
	if err != nil {
		return fmt.Errorf("build EPSS feed client: %w", err)
	}
	workerPool.Register("epss_ingest", ingest.EPSSHandler(st, epss.New(epssClient).Apply))

	// Construct AI/LLM client based on configuration. MockClient is used for
	// development and testing; GeminiClient for production.
	var llm ai.LLMClient
	if cfg.GeminiMock {
		llm = ai.NewMockClient()
		slog.Info("using mock LLM client")
	} else if cfg.GeminiAPIKey != "" {
		llm, err = ai.NewGeminiClient(cfg.GeminiAPIKey, cfg.GeminiModel, cfg.GeminiTimeout)
		if err != nil {
			return fmt.Errorf("creating Gemini client: %w", err)
		}
		slog.Info("using Gemini LLM client", "model", cfg.GeminiModel)
	}

	apiSrv, auditWriter, err := newAPIServer(st, cfg, api.ServerDeps{
		AlertCache:      alertCache,
		AlertEvaluator:  alertEval,
		LLM:             llm,
		EventWriter:     eventWriter,
		ConfigHolder:    configHolder,
		ApplyReload:     applyReload,
		ConfiguredFeeds: generic.ScheduleEntries(genericConfigs),
	})
	if err != nil {
		return err
	}
	// Defers run last-in first-out: this Flush runs after apiSrv.Close and
	// before db.Close, so pending audit entries are written while the pool is open.
	defer auditWriter.Flush()
	defer apiSrv.Close()

	// Wire notification delivery: dispatcher fans out alert events to delivery rows;
	// worker polls delivery rows and executes outbound webhook calls.
	privateDests, err := notify.ParsePrivateDestinations(cfg.WebhookPrivateHosts, cfg.WebhookPrivateCIDRs, cfg.WebhookPrivatePorts)
	if err != nil {
		return fmt.Errorf("webhook private destinations: %w", err)
	}
	deliveryClient, err := notify.BuildSafeClient(privateDests)
	if err != nil {
		return fmt.Errorf("build delivery HTTP client: %w", err)
	}
	dispatcher := notify.NewDispatcher(st, cfg.NotifyDebounceSeconds)
	alertEval.SetDispatcher(dispatcher)
	deliveryWorker := notify.NewWorker(st, deliveryClient, notify.WorkerConfig{
		ClaimBatchSize:      cfg.NotifyClaimBatchSize,
		MaxAttempts:         cfg.NotifyMaxAttempts,
		BackoffBaseSeconds:  cfg.NotifyBackoffBaseSeconds,
		MaxConcurrentPerOrg: cfg.NotifyMaxConcurrentPerOrg,
		RetentionEnabled:    cfg.RetentionCleanupEnabled,

		DigestStatementTimeoutMS: cfg.DBLongStatementTimeoutMS,
	}, reloadableSMTP(configHolder), cfg.ExternalURL, reloadableSigningKeys(configHolder))
	deliveryWorker.SetDispatcher(dispatcher)
	apiSrv.AddHealthCheck(deliveryWorker.Healthy)
	deliveryDone := make(chan struct{})
	go func() {
		deliveryWorker.Start(ctx) //nolint:contextcheck // ctx is the process-lifetime context
		close(deliveryDone)
	}()

	registerAlertJobs(workerPool, st, alertEval)
	registerMaintenanceJobs(workerPool, st, cfg)
	workerPool.RegisterPeriodic(worker.PeriodicTask{
		Name:     "mfa-challenge-cleanup",
		Interval: 1 * time.Hour,
		Fn: func(ctx context.Context) error {
			deleted, err := st.DeleteExpiredChallenges(ctx)
			if err != nil {
				return err
			}
			if deleted > 0 {
				slog.InfoContext(ctx, "mfa: cleaned expired challenges", "count", deleted)
			}
			return nil
		},
	})
	go ingest.NewScheduler(st, scheduledFeeds(cfg, genericConfigs)).Start(ctx) //nolint:contextcheck // ctx is the process-lifetime context
	poolDone := make(chan struct{})
	go func() {
		workerPool.Start(ctx) //nolint:contextcheck // ctx is the process-lifetime context
		close(poolDone)
	}()

	handler := apiSrv.Handler()

	// PLAN.md §18.3: explicit timeouts required to prevent Slowloris attacks.
	// WriteTimeout intentionally omitted — it would count the handler's own time. The API's
	// writeDeadline middleware bounds the time from a response's first byte instead.
	srv := &http.Server{ //nolint:exhaustruct // WriteTimeout intentionally omitted per PLAN.md §18.3
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Metrics endpoint on a separate port so operators can restrict access
	// without exposing it on the public API port.
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsSrv := &http.Server{ //nolint:exhaustruct // minimal metrics server
		Addr:              ":" + cfg.MetricsPort,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		slog.Info("metrics server started", "addr", metricsSrv.Addr)
		if err := metricsSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("metrics server error", "error", err)
		}
	}()

	serverErr := make(chan error, 1)
	go func() {
		slog.Info("server started", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
		close(serverErr)
	}()

	select {
	case err := <-serverErr:
		return fmt.Errorf("server error: %w", err)
	case <-ctx.Done():
		stop() // release signal notification
	}

	slog.Info("shutting down", "timeout_seconds", cfg.ShutdownTimeoutSeconds)
	shutdownCtx, cancel := context.WithTimeout(
		context.Background(),
		time.Duration(cfg.ShutdownTimeoutSeconds)*time.Second,
	)
	defer cancel()

	if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
		slog.Error("metrics server shutdown error", "error", err)
	}
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}

	// Deliveries and jobs in progress may finish before the database closes.
	waitStopped(shutdownCtx, "delivery worker", deliveryDone)
	waitStopped(shutdownCtx, "worker pool", poolDone)

	slog.Info("server stopped")
	return nil
}

// ── worker ────────────────────────────────────────────────────────────────────

func workerCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "worker",
		Short: "Start the standalone worker pool (no HTTP server)",
		RunE:  runWorker,
	}
}

func runWorker(cmd *cobra.Command, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}

	logger := newLogger(cfg, os.Stderr)
	slog.SetDefault(logger)

	ctx, stop := shutdownContext(cmd.Context())
	defer stop()

	// Hot-reloadable config holder, as in serve: SIGHUP updates it, and the delivery worker
	// reads the mail server and the signing secret keys from it.
	configHolder := config.NewHolder(config.LoadFromConfig(cfg))
	stopSIGHUP := config.StartSIGHUPHandler(configHolder, cfg.SecretsFile, func() { applyLogLevel(configHolder.Load()) })
	defer stopSIGHUP()

	db, err := newPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer closePool(db)

	st := store.New(db)
	if err := ensureStartupEncryptionSentinel(ctx, st, cfg); err != nil {
		return err
	}

	// Register DB pool metrics collector so Prometheus can scrape pool utilization.
	prometheus.MustRegister(metrics.NewDBPoolCollector(poolStatter{db}))

	genericConfigs := loadGenericFeeds(cfg)

	alertCache := alert.NewRuleCache()
	alertDB := stdlib.OpenDBFromPool(db)
	defer alertDB.Close() //nolint:errcheck // best-effort cleanup on shutdown
	alertEval := alert.New(alertDB, st, alertCache, slog.Default(), cfg.DBLongStatementTimeoutMS)

	feedClient, err := feed.BuildFeedClient(5*time.Minute, 0)
	if err != nil {
		slog.Error("build feed client", "error", err)
		os.Exit(1)
	}
	workerPool := worker.New(st)
	if len(genericConfigs) > 0 {
		factory := generic.AdapterFactory(genericConfigs)
		workerPool.Register("feed_ingest", ingest.HandlerWithFactoryAndAlerts(st, feedClient, merge.Ingest, factory, alertEval))
	} else {
		workerPool.Register("feed_ingest", ingest.HandlerWithAlerts(st, feedClient, merge.Ingest, alertEval))
	}
	epssClient, err := feed.BuildFeedClient(300*time.Second, 0)
	if err != nil {
		return fmt.Errorf("build EPSS feed client: %w", err)
	}
	workerPool.Register("epss_ingest", ingest.EPSSHandler(st, epss.New(epssClient).Apply))
	registerAlertJobs(workerPool, st, alertEval)

	// Start notification delivery worker alongside the job queue worker pool.
	privateDests, err := notify.ParsePrivateDestinations(cfg.WebhookPrivateHosts, cfg.WebhookPrivateCIDRs, cfg.WebhookPrivatePorts)
	if err != nil {
		return fmt.Errorf("webhook private destinations: %w", err)
	}
	deliveryClient, err := notify.BuildSafeClient(privateDests)
	if err != nil {
		return fmt.Errorf("build delivery HTTP client: %w", err)
	}
	dispatcher := notify.NewDispatcher(st, cfg.NotifyDebounceSeconds)
	deliveryWorker := notify.NewWorker(st, deliveryClient, notify.WorkerConfig{
		ClaimBatchSize:      cfg.NotifyClaimBatchSize,
		MaxAttempts:         cfg.NotifyMaxAttempts,
		BackoffBaseSeconds:  cfg.NotifyBackoffBaseSeconds,
		MaxConcurrentPerOrg: cfg.NotifyMaxConcurrentPerOrg,
		RetentionEnabled:    cfg.RetentionCleanupEnabled,

		DigestStatementTimeoutMS: cfg.DBLongStatementTimeoutMS,
	}, reloadableSMTP(configHolder), cfg.ExternalURL, reloadableSigningKeys(configHolder))
	alertEval.SetDispatcher(dispatcher)
	deliveryWorker.SetDispatcher(dispatcher)
	deliveryDone := make(chan struct{})
	go func() {
		deliveryWorker.Start(ctx) //nolint:contextcheck // ctx is the process-lifetime context
		close(deliveryDone)
	}()

	registerMaintenanceJobs(workerPool, st, cfg)
	workerPool.RegisterPeriodic(worker.PeriodicTask{
		Name:     "mfa-challenge-cleanup",
		Interval: 1 * time.Hour,
		Fn: func(ctx context.Context) error {
			deleted, err := st.DeleteExpiredChallenges(ctx)
			if err != nil {
				return err
			}
			if deleted > 0 {
				slog.InfoContext(ctx, "mfa: cleaned expired challenges", "count", deleted)
			}
			return nil
		},
	})
	go ingest.NewScheduler(st, scheduledFeeds(cfg, genericConfigs)).Start(ctx) //nolint:contextcheck // ctx is the process-lifetime context

	// Metrics endpoint so Prometheus can scrape the standalone worker.
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsSrv := &http.Server{ //nolint:exhaustruct // minimal metrics server
		Addr:              ":" + cfg.MetricsPort,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		slog.Info("metrics server started", "addr", metricsSrv.Addr)
		if err := metricsSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("metrics server error", "error", err)
		}
	}()

	slog.Info("worker started")
	poolDone := make(chan struct{})
	go func() {
		workerPool.Start(ctx) //nolint:contextcheck // ctx is the process-lifetime context
		close(poolDone)
	}()

	<-ctx.Done()
	stop() // release signal notification, so that a second signal ends the process at once
	slog.Info("shutting down", "timeout_seconds", cfg.ShutdownTimeoutSeconds)
	shutdownCtx, cancel := context.WithTimeout(
		context.Background(),
		time.Duration(cfg.ShutdownTimeoutSeconds)*time.Second,
	)
	defer cancel()

	// Jobs and deliveries in progress may finish before the database closes.
	waitStopped(shutdownCtx, "worker pool", poolDone)
	waitStopped(shutdownCtx, "delivery worker", deliveryDone)

	if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
		slog.Error("metrics server shutdown error", "error", err)
	}
	return nil
}

// waitStopped waits until the named component closes done or ctx ends, and logs which.
func waitStopped(ctx context.Context, component string, done <-chan struct{}) {
	select {
	case <-done:
	case <-ctx.Done():
		select {
		case <-done: // stopped too, while ctx was used up on another component
		default:
			slog.Warn(component + " did not stop within shutdown timeout")
			return
		}
	}
	slog.Info(component + " stopped")
}

// closePoolTimeout bounds the wait for database connections at exit.
const closePoolTimeout = 3 * time.Second

// closePool closes the pool at exit. pgxpool's Close waits until every connection is
// returned, and a job that outlasted the shutdown timeout may hold one for up to its
// 10 minute limit; the process exits without it, and stale lock detection releases its job.
func closePool(db *pgxpool.Pool) {
	closed := make(chan struct{})
	go func() {
		db.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closePoolTimeout):
		slog.Warn("database connections still in use at exit")
	}
}

// activationHandler returns a worker.Handler that runs the activation scan for
// a newly created or re-enabled alert rule.
func activationHandler(eval *alert.Evaluator) worker.Handler {
	return func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			RuleID string `json:"rule_id"`
			OrgID  string `json:"org_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return fmt.Errorf("unmarshal activation payload: %w", err)
		}
		ruleID, err := uuid.Parse(p.RuleID)
		if err != nil {
			return fmt.Errorf("parse rule_id: %w", err)
		}
		orgID, err := uuid.Parse(p.OrgID)
		if err != nil {
			return fmt.Errorf("parse org_id: %w", err)
		}
		return eval.EvaluateActivation(ctx, ruleID, orgID)
	}
}

// alertBatchHandler returns a worker.Handler that runs batch alert evaluation.
func alertBatchHandler(eval *alert.Evaluator) worker.Handler {
	return func(ctx context.Context, _ json.RawMessage) error {
		return eval.EvaluateBatch(ctx)
	}
}

// alertEPSSHandler returns a worker.Handler that runs EPSS-triggered alert evaluation.
func alertEPSSHandler(eval *alert.Evaluator) worker.Handler {
	return func(ctx context.Context, _ json.RawMessage) error {
		return eval.EvaluateEPSS(ctx)
	}
}

// alertZombieSweepHandler returns a worker.Handler that moves rules stuck in
// 'activating' with no pending or running activation job to 'error'. It records the run, so
// that the scheduler of any process enqueues the next one an interval later.
func alertZombieSweepHandler(eval *alert.Evaluator, st *store.Store) worker.Handler {
	return func(ctx context.Context, _ json.RawMessage) error {
		if err := eval.SweepZombieActivations(ctx); err != nil {
			return err
		}
		now := time.Now()
		if err := st.UpsertFeedSyncState(ctx, store.FeedSyncState{
			FeedName:      ingest.AlertZombieSweepName,
			LastSuccessAt: &now,
			LastAttemptAt: &now,
		}); err != nil {
			return fmt.Errorf("record activation sweep: %w", err)
		}
		return nil
	}
}

// registerAlertJobs registers the alert evaluation queues on p. Both serve and worker call it.
func registerAlertJobs(p *worker.Pool, st *store.Store, eval *alert.Evaluator) {
	p.Register(store.ActivationQueue, activationHandler(eval))
	p.Register("alert_batch", alertBatchHandler(eval))
	p.Register("alert_epss", alertEPSSHandler(eval))
	p.Register("alert_zombie_sweep", alertZombieSweepHandler(eval, st))
}

// registerMaintenanceJobs registers the system maintenance queues (retention
// cleanup, package assessment and search index rebuild) on p. Both serve and worker call it.
func registerMaintenanceJobs(p *worker.Pool, st *store.Store, cfg *config.Config) {
	p.Register(retention.JobQueue, retentionHandler(st, cfg))
	p.Register(merge.SearchReindexQueue, searchReindexHandler(st, searchReindexSlice))
	p.Register(merge.AssessmentQueue, assessmentHandler(st))
}

// assessmentHandler saves a revision-specific cursor between worker runs.
// On failure the queue retries the slice from its last saved cursor.
func assessmentHandler(st *store.Store) worker.Handler {
	return func(ctx context.Context, payload json.RawMessage) error {
		var progress merge.AssessmentProgress
		if err := json.Unmarshal(payload, &progress); err != nil {
			return fmt.Errorf("read assessment progress: %w", err)
		}
		next, done, err := merge.AssessVersions(ctx, st, progress, 30*time.Second)
		if err != nil {
			return err
		}
		if done {
			slog.InfoContext(ctx, "package version assessment complete", "revision", next.Revision)
			return nil
		}
		data, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("save assessment progress: %w", err)
		}
		return worker.ContinueWith(data)
	}
}

// searchReindexBatchSize is how many CVEs each search index rebuild transaction
// covers. Each CVE in a batch holds one advisory lock until the batch commits,
// so this stays well below the shared lock table size.
const searchReindexBatchSize = 200

// searchReindexSlice is how long one run of a search index rebuild works before it saves
// its progress and lets the job continue in another run. It is well below the shutdown
// timeout, so a process that stops loses no work, and one that is killed loses this much.
const searchReindexSlice = 30 * time.Second

// searchReindexHandler returns a worker.Handler that rebuilds cve_search_index
// for the whole corpus, one slice per run. The job payload holds the progress.
func searchReindexHandler(st *store.Store, slice time.Duration) worker.Handler {
	return func(ctx context.Context, payload json.RawMessage) error {
		var progress merge.RebuildProgress
		if err := json.Unmarshal(payload, &progress); err != nil {
			return fmt.Errorf("unmarshal search reindex payload: %w", err)
		}
		next, done, err := merge.RebuildSearchIndex(ctx, st, searchReindexBatchSize, progress, slice)
		if err != nil {
			return err
		}
		if done {
			slog.InfoContext(ctx, "search index rebuilt", "cves", next.Rebuilt, "left_out", next.LeftOut)
			return nil
		}
		slog.InfoContext(ctx, "search index rebuild in progress", "cves", next.Rebuilt, "left_out", next.LeftOut, "after", next.After)
		nextPayload, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("marshal search reindex progress: %w", err)
		}
		return worker.ContinueWith(nextPayload)
	}
}

// retentionHandler returns a worker.Handler that runs the retention cleanup runner. The job
// payload holds where the run starts. A run that did not get through every table within the
// max runtime has the job run again after retention.RunPause.
func retentionHandler(st *store.Store, cfg *config.Config) worker.Handler {
	return func(ctx context.Context, payload json.RawMessage) error {
		var progress retention.Progress
		if err := json.Unmarshal(payload, &progress); err != nil {
			return fmt.Errorf("unmarshal retention payload: %w", err)
		}
		r := retention.NewRunner(st, retention.Config{
			Enabled:            cfg.RetentionCleanupEnabled,
			BatchSize:          cfg.RetentionCleanupBatchSize,
			MaxRuntimeSeconds:  cfg.RetentionMaxRuntimeSeconds,
			RawPayloadDays:     cfg.RetentionRawPayloadDays,
			FeedFetchLogDays:   cfg.RetentionFeedFetchLogDays,
			JobQueueHours:      cfg.RetentionJobQueueHours,
			AILogDays:          cfg.AILogRetentionDays,
			SecurityEventsDays: cfg.RetentionSecurityEventsDays,
			WatchlistItemsDays: cfg.RetentionWatchlistItemsDays,
			AlertRuleRunsDays:  cfg.RetentionAlertRuleRunsDays,
			AlertEventsDays:    cfg.RetentionAlertEventsDays,
			NotifDelivDays:     cfg.RetentionNotifDeliveriesDays,
			AuditLogDays:       cfg.RetentionAuditLogDays,
		}, slog.Default())
		next, err := r.Run(ctx, progress)
		if err != nil || next.First == "" {
			return err
		}
		nextPayload, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("marshal retention progress: %w", err)
		}
		return worker.ContinueAfter(retention.RunPause, nextPayload)
	}
}

// ── migrate ───────────────────────────────────────────────────────────────────

func migrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Run pending database migrations and exit",
		RunE:  runMigrate,
	}
}

// shutdownContext returns a context that ends when the process gets SIGTERM, SIGINT or one of
// more. The signals then have their default effect again, so a second one ends the process at
// once.
func shutdownContext(parent context.Context, more ...os.Signal) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(parent, append(more, syscall.SIGTERM, syscall.SIGINT)...)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

func runMigrate(cmd *cobra.Command, _ []string) error {
	cfg, err := config.LoadMigration()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// A closed terminal sends SIGHUP, and this command has nothing to reload.
	ctx, stop := shutdownContext(cmd.Context(), syscall.SIGHUP)
	defer stop()

	slog.Info("running migrations")
	return migrateDatabase(ctx, cfg.URL())
}

// autoMigrate acquires a Postgres advisory lock and runs pending migrations.
// The advisory lock prevents concurrent migration runs when multiple instances
// start simultaneously (e.g., Kubernetes rolling update). The lock belongs to the
// session, so it is released when migrateUp closes the connection.
//
// The lock and migrations share the same *sql.DB connection — this is critical
// because pg_advisory_lock is session-scoped and must protect the same session
// that executes the DDL.
func autoMigrate(ctx context.Context, cfg *config.Config) error {
	migrateURL := cfg.DatabaseURL
	if cfg.DatabaseURLMigrate != "" {
		migrateURL = cfg.DatabaseURLMigrate
	}
	return migrateDatabase(ctx, migrateURL)
}

// migrateDatabase runs the pending migrations of the database at migrateURL under an advisory
// lock, so that processes which start together migrate one after the other. When ctx ends it
// finishes the migration that is running and stops with an error (migrateUp).
func migrateDatabase(ctx context.Context, migrateURL string) error {
	db, err := openMigrateDB(migrateURL)
	if err != nil {
		return err
	}
	defer db.Close() //nolint:errcheck

	// Force single connection so the advisory lock and migration DDL share
	// the same Postgres session. Without this, the pool could route the lock
	// and the DDL to different backend connections.
	db.SetMaxOpenConns(1)

	// Verify connectivity before acquiring lock.
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}

	// Acquire advisory lock — waits until available, released on disconnect.
	// There is no explicit unlock: the migration driver holds the pool's only
	// connection until it closes, and closing it ends the session.
	if err := lockMigrations(ctx, db); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}

	return migrateUp(ctx, db)
}

// migrationLockPoll is how often a process that waits for the migration lock asks for it.
const migrationLockPoll = 500 * time.Millisecond

// lockMigrations takes the migration lock for db's session once no other process has it. It
// asks again and again: a session that waits inside pg_advisory_lock keeps a snapshot open,
// and CREATE INDEX CONCURRENTLY in the process that has the lock waits for every open
// snapshot, so the two would wait for each other until Postgres ends one of them.
func lockMigrations(ctx context.Context, db *sql.DB) error {
	ticker := time.NewTicker(migrationLockPoll)
	defer ticker.Stop()
	for waiting := false; ; waiting = true {
		var locked bool
		// hashtext('cvertops-migrate') returns a stable int32.
		if err := db.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(hashtext('cvertops-migrate'))").Scan(&locked); err != nil {
			return err
		}
		if locked {
			return nil
		}
		if !waiting {
			slog.Info("waiting for another process to finish its migrations")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// openMigrateDB opens a database/sql connection for running migrations.
// golang-migrate requires *sql.DB; this uses pgx's stdlib adapter.
// Uses DATABASE_URL_MIGRATE if set, otherwise falls back to DATABASE_URL.
func openMigrateDB(migrateURL string) (*sql.DB, error) {
	connCfg, err := pgx.ParseConfig(migrateURL)
	if err != nil {
		return nil, fmt.Errorf("parse db url: %w", err)
	}
	// Simple query protocol + MultiStatementEnabled: each statement in the migration
	// file runs as its own ExecContext call in autocommit, allowing CREATE INDEX CONCURRENTLY.
	connCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	return stdlib.OpenDB(*connCfg), nil
}

// migrateUp applies all pending migrations on the given database connection,
// then closes db. When ctx ends, the migration that is running goes on to its end, so that it
// is not left half applied and the schema version not marked dirty; no other one starts, and
// migrateUp returns an error if any is missing.
func migrateUp(ctx context.Context, db *sql.DB) error {
	latest, err := migrations.LatestVersion()
	if err != nil {
		return fmt.Errorf("embedded migrations: %w", err)
	}
	m, err := newMigrator(db)
	if err != nil {
		return err
	}
	defer func() {
		if srcErr, dbErr := m.Close(); srcErr != nil || dbErr != nil {
			slog.Error("close migrator", "source_error", srcErr, "database_error", dbErr)
		}
	}()

	defer context.AfterFunc(ctx, func() {
		slog.Warn("stopping after the running migration; a second signal stops it at once and can leave the schema version dirty")
	})()

	// One migration at a time, so that the process can stop between two of them.
	for {
		version, dirty, err := m.Version()
		if err != nil && !errors.Is(err, migrate.ErrNilVersion) {
			return fmt.Errorf("read schema version: %w", err)
		}
		if err == nil && !dirty && version == uint(latest) { //nolint:gosec // G115: a version from a file name, never negative
			slog.Info("migrations complete", "version", version)
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("stopped by a signal at schema version %d of %d: run it again to apply the rest", version, latest)
		}
		if err := m.Steps(1); err != nil {
			return fmt.Errorf("migrate up: %w", err)
		}
	}
}

// newMigrator returns a migrator from the embedded migrations to db.
func newMigrator(db *sql.DB) (*migrate.Migrate, error) {
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("migration source: %w", err)
	}

	driver, err := migratepg.WithInstance(db, &migratepg.Config{MultiStatementEnabled: true})
	if err != nil {
		return nil, fmt.Errorf("migration driver: %w", err)
	}

	m, err := migrate.NewWithInstance("iofs", src, "postgres", driver)
	if err != nil {
		return nil, fmt.Errorf("migrate init: %w", err)
	}
	return m, nil
}

// ── import-bulk ───────────────────────────────────────────────────────────────

func importBulkCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "import-bulk",
		Short: "Import a local bulk data file for a feed source (not built: always fails)",
		RunE: func(_ *cobra.Command, _ []string) error {
			return errors.New("import-bulk is not built and imported nothing: the scheduled feeds load the CVE data from their sources")
		},
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

// newPool creates and validates a pgxpool with all required settings from
// PLAN.md §18.3 and §19.2 (PgBouncer compatibility, statement timeout, pool
// sizing).
//
// Retries up to 10 times with linear backoff to handle Docker Compose startup
// race where Postgres is not immediately ready (PLAN.md §18.3).
func newPool(ctx context.Context, cfg *config.Config) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	// PgBouncer transaction-pooling compatibility (PLAN.md §19.2).
	execMode, err := store.ParseQueryExecMode(cfg.DBQueryExecMode)
	if err != nil {
		return nil, err
	}
	poolCfg.ConnConfig.DefaultQueryExecMode = execMode
	store.ScanTimestampsInUTC(poolCfg)

	// Global per-query statement timeout prevents runaway queries from holding
	// connections indefinitely (PLAN.md §19.2).
	poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.Itoa(cfg.DBStatementTimeoutMS)

	// Pool sizing — prevents connection multiplication across instances
	// (PLAN.md §19.2: DB_MAX_CONNS × instances < postgres_max_connections − 10).
	poolCfg.MaxConns = cfg.DBMaxConns
	poolCfg.MaxConnIdleTime = cfg.DBMaxConnIdleTime

	var (
		db      *pgxpool.Pool
		connErr error
	)
	for attempt := 1; attempt <= 10; attempt++ {
		db, connErr = pgxpool.NewWithConfig(ctx, poolCfg)
		if connErr == nil {
			if connErr = db.Ping(ctx); connErr == nil {
				break
			}
			db.Close()
		}
		slog.Warn("database not ready, retrying",
			"attempt", attempt,
			"error", connErr,
		)
		// time.NewTimer (not time.After) to avoid leaking the timer if ctx
		// is cancelled before the timer fires (pitfalls §timer-leak).
		timer := time.NewTimer(time.Duration(attempt) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	if connErr != nil {
		return nil, fmt.Errorf("database unavailable after retries: %w", connErr)
	}

	// PLAN.md §19.2: warn if DB_MAX_CONNS is dangerously close to Postgres's
	// server-side max_connections limit. This prevents connection exhaustion
	// when multiple instances share the same Postgres server.
	var pgMaxConnsStr string
	if err := db.QueryRow(ctx, "SHOW max_connections").Scan(&pgMaxConnsStr); err == nil {
		if pgMaxConns, err := strconv.Atoi(pgMaxConnsStr); err == nil {
			if int(cfg.DBMaxConns) > int(float64(pgMaxConns)*0.8) {
				slog.Warn("DB_MAX_CONNS exceeds 80% of Postgres max_connections",
					"db_max_conns", cfg.DBMaxConns,
					"postgres_max_connections", pgMaxConns,
				)
			}
		}
	}

	// Advisory schema version check: warn if the applied schema version does
	// not match the version the binary was compiled for. This catches
	// misconfigured deployments where migrations haven't been applied yet
	// (PLAN.md §18 advisory item).
	expectedSchemaVersion, err := migrations.LatestVersion()
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("embedded migrations: %w", err)
	}
	var schemaVersion int
	err = db.QueryRow(ctx,
		"SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1",
	).Scan(&schemaVersion)
	if err == nil && schemaVersion != expectedSchemaVersion {
		slog.Warn("schema version mismatch — run `cvert-ops migrate`",
			"applied_version", schemaVersion,
			"expected_version", expectedSchemaVersion,
		)
	}

	return db, nil
}

// newAPIServer builds the HTTP API server for the serve command. It fills in the
// dependencies the serve command owns (audit writer, schema version and build
// info) on top of the components the caller passes in deps. The caller must
// Flush the returned audit writer after the HTTP server stops, before the
// database pool closes, so pending audit entries are written.
func newAPIServer(st *store.Store, cfg *config.Config, deps api.ServerDeps) (*api.Server, *audit.Writer, error) {
	expectedSchemaVersion, err := migrations.LatestVersion()
	if err != nil {
		return nil, nil, fmt.Errorf("embedded migrations: %w", err)
	}
	auditWriter := audit.NewWriter(st, slog.Default())
	deps.AuditWriter = auditWriter
	deps.ExpectedSchemaVersion = expectedSchemaVersion
	deps.VersionInfo = api.VersionInfo{
		Version:   version,
		Commit:    commit,
		BuildTime: buildTime,
	}
	srv, err := api.NewServer(st, cfg, deps)
	if err != nil {
		return nil, nil, fmt.Errorf("api server init: %w", err)
	}
	return srv, auditWriter, nil
}

// validateConfig enforces startup invariants of serve and worker that environment
// parsing cannot express: JWT_SECRET minimum length, a valid SSO_ENCRYPTION_KEY
// (and SSO_ENCRYPTION_KEY_PREVIOUS when set), a known LOG_LEVEL, and HTTPS for
// EXTERNAL_URL outside development. Commands that call config.Load but do not need the key to start
// (doctor, quota, validate-feeds) start without it; migrate reads only
// config.LoadMigration.
func validateConfig(cfg *config.Config) error {
	if len(cfg.JWTSecret) < 32 {
		return fmt.Errorf("JWT_SECRET must be at least 32 bytes (got %d)", len(cfg.JWTSecret))
	}
	// The key encrypts SSO client secrets, TOTP secrets and webhook signing secrets.
	// The hint does not say to generate a key: a bad previous key must be
	// corrected to the key in use before the change, not replaced.
	if _, _, err := cfg.EncryptionKeys(); err != nil {
		return fmt.Errorf("%w (keys are made with: openssl rand -hex 32)", err)
	}
	if _, err := config.ParseLogLevel(cfg.LogLevel); err != nil {
		return err
	}
	if !cfg.IsDevelopment() && !strings.HasPrefix(cfg.ExternalURL, "https://") {
		return fmt.Errorf("EXTERNAL_URL must use https:// in non-development environments (got %q)", cfg.ExternalURL)
	}
	if !cfg.IsDevelopment() && strings.HasPrefix(cfg.ExternalURL, "https://") && !cfg.CookieSecure {
		return fmt.Errorf("COOKIE_SECURE must be true when EXTERNAL_URL uses HTTPS in non-development environments")
	}
	return nil
}

// newLogger creates a slog.Logger based on the configured log level and format.
// logLevel is the dynamic log level used by the global logger.
// Updated at startup and on config reload via SIGHUP.
var logLevel slog.LevelVar

// The logger writes to out, and every record logged with a context carries the
// attributes that context holds (request_id, user_id, org_id; logpkg.NewHandler).
func newLogger(cfg *config.Config, out io.Writer) *slog.Logger {
	// validateConfig has refused a name that is no level.
	level, _ := config.ParseLogLevel(cfg.LogLevel)
	logLevel.Set(level)

	opts := &slog.HandlerOptions{Level: &logLevel}
	if cfg.LogFormat == "text" || cfg.IsDevelopment() {
		return slog.New(logpkg.NewHandler(slog.NewTextHandler(out, opts)))
	}
	return slog.New(logpkg.NewHandler(slog.NewJSONHandler(logpkg.EscapeJSON(out), opts)))
}

// poolStatter adapts *pgxpool.Pool to the metrics.PoolStatter interface.
type poolStatter struct{ pool *pgxpool.Pool }

func (p poolStatter) PoolStats() metrics.PoolStats {
	s := p.pool.Stat()
	return metrics.PoolStats{
		AcquiredConns: s.AcquiredConns(),
		IdleConns:     s.IdleConns(),
		MaxConns:      s.MaxConns(),
		TotalConns:    s.TotalConns(),
	}
}
