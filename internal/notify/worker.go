// ABOUTME: Delivery worker: polls notification_deliveries, dispatches to webhook or email.
// ABOUTME: Per-org semaphore caps concurrent deliveries. sync.WaitGroup for graceful shutdown.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// kindResolution is the notification_deliveries.kind of a resolution notification, and
// the event_type its webhook body names.
const kindResolution = "resolution"

// WorkerConfig holds delivery worker tuning parameters (sourced from config.Config).
type WorkerConfig struct {
	ClaimBatchSize      int
	MaxAttempts         int
	BackoffBaseSeconds  int
	MaxConcurrentPerOrg int
	StuckThreshold      time.Duration // default 2 minutes if zero; at least minStuckThreshold
	RetentionEnabled    bool          // gate for retention job scheduling
	// DigestStatementTimeoutMS is the statement timeout of a digest's CVE query, which can
	// cover the whole corpus; defaultDigestStatementTimeoutMS if zero.
	DigestStatementTimeoutMS int
}

// defaultDigestStatementTimeoutMS is the default of DB_LONG_STATEMENT_TIMEOUT_MS.
const defaultDigestStatementTimeoutMS = 120000

// minStuckThreshold is the shortest WorkerConfig.StuckThreshold: the longest that a
// delivery can go without refreshing updated_at while it is sending. For a chunked delivery
// that is its attempt's time budget, by which its pacing waits end and of which Slack's is
// the longest of any format, and the client timeout of the chunk sent last; for an email it
// is the sum of its time limits. With a shorter threshold, stuck-delivery recovery could
// hand a delivery still sending to another claim, and both would send. StuckThreshold has
// no environment setting, so only a caller's bug can set it lower.
var minStuckThreshold = max(slackAttemptBudget+outboundClientTimeout, defaultEmailTimeLimits.total())

// Worker polls notification_deliveries and executes outbound deliveries (webhook or email).
type Worker struct {
	store        *store.Store
	client       *http.Client
	cfg          WorkerConfig
	smtp         SMTPSource // read at each email
	externalURL  string
	keys         EncryptionKeys // decrypts webhook signing secrets, read at each delivery
	log          *slog.Logger
	sems         map[uuid.UUID]chan struct{} // per-org semaphores, lazy-init
	semsLastUsed map[uuid.UUID]time.Time     // last use time per org semaphore
	semsMu       sync.Mutex
	wg           sync.WaitGroup
	dispatcher   *Dispatcher
	lastClaimAt  atomic.Value      // stores time.Time; zero value means never started
	pacer        *destinationPacer // paces Slack messages per URL; slackPacer, shared by every Worker
	teamsPacer   *destinationPacer // paces Teams messages per URL; teamsPacer, shared by every Worker
	// lookUpChannel reads a delivery's channel, nil if it was deleted; it is the
	// store's GetNotificationChannelForDelivery, replaced only by tests.
	lookUpChannel func(ctx context.Context, id uuid.UUID) (*store.NotificationChannelForDeliveryRow, error)
	// recordChunkSent records a chunk of a delivery as sent; it is the store's
	// RecordChunkSent, replaced only by tests.
	recordChunkSent func(ctx context.Context, claim store.ClaimedDelivery, destination string, sent int) (owned bool, err error)
	// recordRecipients records the mail server's answers for an email's recipients; it is
	// the store's RecordEmailRecipients, replaced only by tests.
	recordRecipients func(ctx context.Context, claim store.ClaimedDelivery, accepted, refused []string) (owned bool, err error)
	// renewClaim confirms the claim and refreshes the delivery's updated_at right
	// before a chunk or an email is sent; it is the store's RenewDeliveryClaim, replaced only by
	// tests.
	renewClaim func(ctx context.Context, claim store.ClaimedDelivery) (owned bool, err error)
	// chunkTimeout bounds one chunk's request, counted from before its claim renewal;
	// it is outboundClientTimeout, replaced only by tests.
	chunkTimeout time.Duration
	// emailTimeout is how long after an email's rendering its sending must end; it is the
	// sum of defaultEmailTimeLimits, replaced only by tests.
	emailTimeout time.Duration
	// claimInterval and digestInterval are the times between Start's claims and between its
	// digest runs; defaultClaimInterval and defaultDigestInterval, replaced only by tests.
	claimInterval  time.Duration
	digestInterval time.Duration
	digestRunning  atomic.Bool // a digest run started by startDigest is in progress
	// digestRetries has no mutex: only runDigest uses it, and startDigest runs one at a time.
	digestRetries digestRetries
	// recoveryPageSize is the most orphaned events one recovery pass reads; it is
	// defaultRecoveryPageSize, replaced only by tests.
	recoveryPageSize int
	// recoveryBound returns the newest fire time a recovery pass reads; it is the
	// store's AlertRecoveryBound, replaced only by tests.
	recoveryBound func(ctx context.Context) (time.Time, error)
	// orphanPage reads one page of orphaned events after a cursor; it is the store's
	// OrphanedAlertEvents, replaced only by tests.
	orphanPage func(ctx context.Context, cursorTime time.Time, cursorID uuid.UUID, bound time.Time, limit int) ([]generated.OrphanedAlertEventsRow, error)
	// recovery is the orphan recovery traversal in progress. Only the goroutine that
	// runs recovery passes (the recovery ticker in Start, or RunRecoveryOnce in tests)
	// reads or writes it, so it needs no mutex.
	recovery recoveryTraversal
}

// recoveryTraversal is one walk of recovery passes over the orphaned events, in
// (last_fired_at, id) order, that fired before a bound read when the walk started.
// Each pass reads the page after the cursor and moves the cursor to the page's last
// row; a short page ends the walk.
type recoveryTraversal struct {
	active     bool
	bound      time.Time
	cursorTime time.Time
	cursorID   uuid.UUID
}

const (
	defaultClaimInterval  = 5 * time.Second
	defaultDigestInterval = 60 * time.Second
)

// defaultRecoveryPageSize is the most orphaned events one recovery pass reads.
const defaultRecoveryPageSize = 100

// NewWorker creates a Worker. client should be the production safeurl-wrapped client.
// keys gives the keys webhook signing secrets are decrypted with; the worker calls it
// at each webhook delivery. smtp gives the mail server; the worker calls it at each email.
// It panics when cfg.MaxConcurrentPerOrg is below 1: with no delivery slot per org the
// claim loop would return every claimed delivery to pending for ever while the worker
// reports itself healthy, and a negative limit cannot size the slots. config.Load
// refuses such a NOTIFY_MAX_CONCURRENT_PER_ORG, so reaching the panic is a caller's bug.
// It also panics when cfg.StuckThreshold is set below minStuckThreshold.
func NewWorker(st *store.Store, client *http.Client, cfg WorkerConfig, smtp SMTPSource, externalURL string, keys EncryptionKeys) *Worker {
	if cfg.MaxConcurrentPerOrg < 1 {
		panic(fmt.Sprintf("notify.NewWorker: MaxConcurrentPerOrg must be at least 1, got %d", cfg.MaxConcurrentPerOrg))
	}
	if cfg.StuckThreshold == 0 {
		cfg.StuckThreshold = 2 * time.Minute
	}
	if cfg.StuckThreshold < minStuckThreshold {
		panic(fmt.Sprintf("notify.NewWorker: StuckThreshold must be at least %v, got %v", minStuckThreshold, cfg.StuckThreshold))
	}
	if cfg.DigestStatementTimeoutMS == 0 {
		cfg.DigestStatementTimeoutMS = defaultDigestStatementTimeoutMS
	}
	return &Worker{
		store:            st,
		client:           client,
		cfg:              cfg,
		smtp:             smtp,
		externalURL:      externalURL,
		keys:             keys,
		log:              slog.Default(),
		sems:             make(map[uuid.UUID]chan struct{}),
		semsLastUsed:     make(map[uuid.UUID]time.Time),
		pacer:            slackPacer,
		teamsPacer:       teamsPacer,
		lookUpChannel:    st.GetNotificationChannelForDelivery,
		recordChunkSent:  st.RecordChunkSent,
		recordRecipients: st.RecordEmailRecipients,
		renewClaim:       st.RenewDeliveryClaim,
		chunkTimeout:     outboundClientTimeout,
		emailTimeout:     defaultEmailTimeLimits.total(),
		claimInterval:    defaultClaimInterval,
		digestInterval:   defaultDigestInterval,
		digestRetries:    digestRetries{},
		recoveryPageSize: defaultRecoveryPageSize,
		recoveryBound:    st.AlertRecoveryBound,
		orphanPage:       st.OrphanedAlertEvents,
	}
}

// SetDispatcher injects the Dispatcher used by the orphaned-event recovery ticker.
func (w *Worker) SetDispatcher(d *Dispatcher) {
	w.dispatcher = d
}

// Start runs the worker until ctx is cancelled.
func (w *Worker) Start(ctx context.Context) {
	w.lastClaimAt.Store(time.Now()) // mark alive for /readyz before first tick
	claimTicker := time.NewTicker(w.claimInterval)
	stuckTicker := time.NewTicker(60 * time.Second)
	recoveryTicker := time.NewTicker(5 * time.Minute)
	digestTicker := time.NewTicker(w.digestInterval)
	evictTicker := time.NewTicker(semaphoreEvictionAge)
	defer claimTicker.Stop()
	defer stuckTicker.Stop()
	defer recoveryTicker.Stop()
	defer digestTicker.Stop()
	defer evictTicker.Stop()
	w.wg.Go(func() { checkAtStartAndEvery(ctx, retentionCheckInterval, w.scheduleRetention) })

	for {
		select {
		case <-ctx.Done():
			w.wg.Wait()
			return
		case <-claimTicker.C:
			// Update health timestamp BEFORE runClaim — runClaim waits on the
			// database for the claim and for each delivery it returns to pending
			// when its org has no free slot, and a slow database would make
			// Healthy() return false even though the event loop is alive.
			w.lastClaimAt.Store(time.Now())
			w.runClaim(ctx)
		case <-stuckTicker.C:
			w.runStuckReset(ctx)
		case <-recoveryTicker.C:
			w.runRecovery(ctx)
		case <-digestTicker.C:
			w.startDigest(ctx)
		case <-evictTicker.C:
			w.evictStaleSemaphores()
		}
	}
}

// Healthy reports whether the delivery worker's claim loop is running.
// Returns false if the worker has never ticked or the last tick is stale.
func (w *Worker) Healthy() bool {
	v := w.lastClaimAt.Load()
	if v == nil {
		return false
	}
	lastTick := v.(time.Time)
	return time.Since(lastTick) < 2*defaultClaimInterval
}

// RunOnce executes one claim tick and waits for all goroutines to finish. Used in tests only.
func (w *Worker) RunOnce(ctx context.Context) {
	w.runClaim(ctx)
	w.wg.Wait()
}

// RunRetentionScheduleOnce executes a single retention scheduling tick. Used in tests only.
func (w *Worker) RunRetentionScheduleOnce(ctx context.Context) {
	w.scheduleRetention(ctx)
}

// RunStuckResetOnce executes a single stuck-delivery reset tick. Used in tests only.
func (w *Worker) RunStuckResetOnce(ctx context.Context) {
	w.runStuckReset(ctx)
}

// RunRecoveryOnce executes a single orphaned-event recovery tick. Used in tests only.
// It must not run concurrently with Start: the recovery traversal state has no mutex,
// and Start's recovery ticker also runs recovery passes.
func (w *Worker) RunRecoveryOnce(ctx context.Context) {
	w.runRecovery(ctx)
}

// RunDigestOnce executes a single digest tick. Used in tests only. It must not run
// concurrently with Start or with itself, because digestRetries has no mutex.
func (w *Worker) RunDigestOnce(ctx context.Context) {
	w.runDigest(ctx)
}

func (w *Worker) runClaim(ctx context.Context) {
	// ClaimPendingDeliveries atomically claims and marks rows as processing.
	rows, err := w.store.ClaimPendingDeliveries(ctx, w.cfg.ClaimBatchSize)
	if err != nil {
		w.log.Error("claim pending deliveries", "err", err)
		return
	}
	if len(rows) == 0 {
		return
	}

	// Detach from parent context so in-flight deliveries survive shutdown.
	// The worker's wg.Wait() in Start() ensures graceful completion.
	detached := context.WithoutCancel(ctx)

	for _, row := range rows {
		row := row
		sem := w.semaphore(row.OrgID)
		// The claim tick never waits for an org's slot: one org's slow deliveries
		// would otherwise hold every other org's claimed deliveries and the stuck
		// reset, which share this goroutine (PLAN.md §11.2).
		select {
		case sem <- struct{}{}:
		default:
			w.release(detached, row, orgSlotWaitSeconds, slog.LevelDebug,
				"org has no free delivery slot; delivery returned to pending")
			continue
		}
		w.wg.Add(1)
		go func() {
			// Deferred calls run last first: the slot is freed before wg.Done, so
			// when wg.Wait returns every finished delivery's slot is free again.
			defer w.wg.Done()
			defer func() { <-sem }()
			w.deliver(detached, row)
		}()
	}
}

// unknownChannelType is the channel_type of the delivery metrics for a delivery whose
// channel was not read.
const unknownChannelType = "unknown"

func (w *Worker) deliver(ctx context.Context, row store.ClaimedDelivery) {
	start := time.Now()
	ch, err := w.lookUpChannel(ctx, row.ChannelID)
	if err != nil {
		w.recordFailure(ctx, row, unknownChannelType, &storeError{op: "channel lookup", err: err}, start)
		return
	}
	if ch == nil {
		// The lookup leaves out a deleted channel, whose queued deliveries stay queued.
		w.log.Info("delivery failed: its channel was deleted", "id", row.ID, "channel_id", row.ChannelID)
		const reason = "channel lookup failed"
		w.exhaust(ctx, row, store.DeliveryFailure{Detail: reason, ForOrg: withReached(len(row.RecipientsAccepted), reason)})
		metrics.NotificationDeliveriesTotal.WithLabelValues(unknownChannelType, "failure").Inc()
		metrics.NotificationDeliveryDuration.WithLabelValues(unknownChannelType).Observe(time.Since(start).Seconds())
		return
	}

	var sendErr error
	switch ch.Type {
	case "webhook":
		sendErr = w.deliverWebhook(ctx, row, ch)
	case "email":
		sendErr = w.deliverEmail(ctx, row, ch)
	default:
		msg := fmt.Sprintf("unsupported channel type: %s", ch.Type)
		w.exhaust(ctx, row, store.DeliveryFailure{Detail: msg, ForOrg: msg})
		metrics.NotificationDeliveriesTotal.WithLabelValues(ch.Type, "failure").Inc()
		metrics.NotificationDeliveryDuration.WithLabelValues(ch.Type).Observe(time.Since(start).Seconds())
		return
	}

	// Another claim owns the delivery: its worker sends and records the result.
	if errors.Is(sendErr, errClaimLost) {
		w.logClaimLost(row, "sending stopped")
		return
	}

	// A chunked delivery stopped at its attempt's time budget has not failed: it goes
	// back to pending, due when the pacing slot it could not have is free, and a later
	// claim sends the rest. It is counted in no delivery metric.
	var budgetErr *attemptBudgetUsedError
	if errors.As(sendErr, &budgetErr) {
		w.release(ctx, row, budgetErr.delaySeconds, slog.LevelInfo,
			"delivery attempt time budget used; delivery returned to pending to send the rest",
			"chunks_left", budgetErr.chunksLeft)
		return
	}

	if sendErr == nil {
		owned, err := w.store.CompleteDelivery(ctx, row)
		if err != nil {
			w.log.Error("complete delivery", "id", row.ID, "err", err)
		} else if !owned {
			w.logClaimLost(row, "succeeded")
		}
		metrics.NotificationDeliveriesTotal.WithLabelValues(ch.Type, "success").Inc()
		metrics.NotificationDeliveryDuration.WithLabelValues(ch.Type).Observe(time.Since(start).Seconds())
		return
	}

	w.recordFailure(ctx, row, ch.Type, sendErr, start)
}

// recordFailure records the failure sendErr of an attempt at row, begun at start, to a
// channel of channelType. The delivery ends when sendErr is permanent or this was its last
// attempt: as failed, or as succeeded when it is an email that reached somebody
// (store.ExhaustDelivery). Otherwise it goes back to pending, due after its backoff.
func (w *Worker) recordFailure(ctx context.Context, row store.ClaimedDelivery, channelType string, sendErr error, start time.Time) {
	failure := store.DeliveryFailure{Detail: sendErr.Error(), ForOrg: ErrorForOrg(sendErr).Error()}
	recipientsErr, namesRecipients := errors.AsType[*recipientsError](sendErr)
	reached := len(row.RecipientsAccepted)
	if namesRecipients {
		reached = len(recipientsErr.Accepted)
	} else {
		failure.ForOrg = withReached(reached, failure.ForOrg)
	}
	nextAttempt := int(row.AttemptCount) + 1
	// Permanent errors should exhaust immediately — retrying will never help.
	permanent := isPermanentDeliveryError(sendErr, channelType)
	last := permanent || nextAttempt >= w.cfg.MaxAttempts
	result := "exhausted"
	switch {
	case last && reached > 0:
		w.log.Warn("email reached only some of its recipients", "id", row.ID, "err", sendErr, "attempt", nextAttempt)
		result = "success"
	case permanent:
		w.log.Warn("permanent delivery failure", "id", row.ID, "type", channelType, "err", sendErr)
	default:
		w.log.Warn("delivery failed", "id", row.ID, "type", channelType, "err", sendErr, "attempt", nextAttempt)
	}
	if last {
		w.exhaust(ctx, row, failure)
		metrics.NotificationDeliveriesTotal.WithLabelValues(channelType, result).Inc()
		metrics.NotificationDeliveryDuration.WithLabelValues(channelType).Observe(time.Since(start).Seconds())
		return
	}

	backoff := retryDelaySeconds(w.backoffSeconds(nextAttempt), retryAfterSeconds(sendErr))
	owned, err := w.store.RetryDelivery(ctx, row, backoff, failure)
	if err != nil {
		w.log.Error("retry delivery", "id", row.ID, "err", err)
	} else if !owned {
		w.logClaimLost(row, "retry")
	}

	// Record metrics AFTER DB writes (tp§9.6).
	metrics.NotificationDeliveriesTotal.WithLabelValues(channelType, "failure").Inc()
	metrics.NotificationDeliveryDuration.WithLabelValues(channelType).Observe(time.Since(start).Seconds())
}

// withReached returns reason, why a delivery ended without naming its recipients, with how
// many of them earlier attempts reached.
func withReached(reached int, reason string) string {
	if reached == 0 {
		return reason
	}
	return fmt.Sprintf("the message reached %s; for the others: %s", counted(reached, "recipient"), reason)
}

func (w *Worker) deliverWebhook(ctx context.Context, row store.ClaimedDelivery, ch *store.NotificationChannelForDeliveryRow) error {
	// Config errors are permanent: the channel data won't change between retries. A
	// missing or undecryptable signing secret is permanent too, and nothing is sent
	// unsigned: the recorded error is the sentinel's text alone, which tells the org
	// to rotate the secret or says that the configured keys cannot decrypt it.
	cfg, err := ChannelWebhookConfig(ch, w.keys, w.log)
	if err != nil {
		return &permanentDeliveryError{err: err}
	}
	if f, ok := w.chunkedFormat(cfg.Format); ok {
		return w.deliverChunks(ctx, row, cfg, f)
	}
	body, err := webhookBody(row)
	if err != nil {
		return &permanentDeliveryError{err: fmt.Errorf("build webhook body: %w", err)}
	}
	return Send(ctx, w.client, cfg, body)
}

// webhookBody returns the request body for a delivery. A resolution's stored payload is an
// array like an alert's, so it is sent inside an object that names the event: a receiver
// written for alert arrays must not read a resolved CVE as a new match.
func webhookBody(row store.ClaimedDelivery) ([]byte, error) {
	if row.Kind != kindResolution {
		return row.Payload, nil
	}
	return json.Marshal(struct {
		EventType string          `json:"event_type"`
		CVEs      json.RawMessage `json:"cves"`
	}{EventType: kindResolution, CVEs: row.Payload})
}

// ruleIdentity returns the name and ID that an email, Slack or Teams message about a rule's
// delivery shows. The name is a general one only when the rule does not exist: a failed read
// is a *storeError, so that no message goes out without the rule's name.
func (w *Worker) ruleIdentity(ctx context.Context, row store.ClaimedDelivery) (name, id string, err error) {
	name = "Alert Rule"
	if !row.RuleID.Valid {
		return name, "", nil
	}
	ruleName, err := w.store.GetAlertRuleName(ctx, row.RuleID.UUID)
	if err != nil {
		return "", "", &storeError{op: "rule name lookup", err: err}
	}
	if ruleName != "" {
		name = ruleName
	}
	return name, row.RuleID.UUID.String(), nil
}

// reportName returns the report name that a digest delivery's email, Slack or Teams messages
// show. As in ruleIdentity, a failed read is a *storeError.
func (w *Worker) reportName(ctx context.Context, row store.ClaimedDelivery) (string, error) {
	if row.ReportID.Valid {
		name, err := w.store.GetScheduledReportName(ctx, row.ReportID.UUID)
		if err != nil {
			return "", &storeError{op: "report name lookup", err: err}
		}
		if name != "" {
			return name, nil
		}
	}
	return "Digest Report", nil
}

// deliverEmail sends row's message to the channel's recipients that have no answer from the
// mail server yet: neither one that took the message for them nor one that refused them for
// good, on this or an earlier attempt. The answers are recorded under the worker's claim
// before the attempt ends. The error says who has not got the message, over all attempts;
// errClaimLost means that another claim owns the delivery. A message accepted but not
// recorded is sent again on the retry.
func (w *Worker) deliverEmail(ctx context.Context, row store.ClaimedDelivery, ch *store.NotificationChannelForDeliveryRow) error {
	// Parse channel config for recipients. Config errors are permanent — the
	// channel data won't change between retries.
	emailCfg, err := ParseEmailSettings(ch.Config)
	if err != nil {
		return &permanentDeliveryError{err: fmt.Errorf("parse email config: %w", err)}
	}
	if err := CheckEmailRecipients(emailCfg.Recipients); err != nil {
		return &permanentDeliveryError{err: fmt.Errorf("check email recipients: %w", err)}
	}
	recipients := slices.DeleteFunc(emailCfg.Recipients, func(recipient string) bool {
		address := emailAddress(recipient)
		return containsAddress(row.RecipientsAccepted, address) || containsAddress(row.RecipientsRefused, address)
	})

	var outcome EmailOutcome
	if len(recipients) > 0 {
		outcome, err = w.sendEmail(ctx, row, recipients)
		if err != nil {
			return err
		}
	}
	if len(outcome.Accepted)+len(outcome.Refused) > 0 {
		owned, err := w.recordRecipients(ctx, row, outcome.Accepted, outcome.Refused)
		if err != nil {
			return &storeError{op: "recording the recipients", err: err}
		}
		if !owned {
			return errClaimLost
		}
	}
	outcome.Accepted = append(row.RecipientsAccepted, outcome.Accepted...)
	outcome.Refused = append(row.RecipientsRefused, outcome.Refused...)
	return outcome.Err()
}

// sendEmail sends row's message to recipients. A message that could not be prepared is an
// outcome in which nobody was reached; the only error is errClaimLost.
func (w *Worker) sendEmail(ctx context.Context, row store.ClaimedDelivery, recipients []string) (EmailOutcome, error) {
	notSent := func(err error) EmailOutcome {
		return EmailOutcome{
			Waiting:   emailAddresses(recipients),
			err:       err,
			permanent: isPermanentDeliveryError(err, "email"),
		}
	}
	subject, htmlBody, textBody, err := w.renderEmail(ctx, row)
	if err != nil {
		return notSent(err), nil
	}
	// The time limit runs from before the renewal, so a worker that stalls after it for
	// that long sends nothing.
	ctx, cancel := context.WithTimeout(ctx, w.emailTimeout)
	defer cancel()
	// A worker can stall in the reads above for longer than the stuck threshold; the
	// renewal tells it whether it still owns the delivery before it sends, and restarts the
	// stuck clock at the send.
	owned, err := w.renewClaim(ctx, row)
	if err != nil {
		return notSent(&storeError{op: "claim renewal", err: err}), nil
	}
	if !owned {
		return EmailOutcome{}, errClaimLost
	}
	return EmailSendToEach(ctx, w.smtp(), recipients, subject, htmlBody, textBody), nil
}

// renderEmail returns the subject and the two bodies of row's message.
func (w *Worker) renderEmail(ctx context.Context, row store.ClaimedDelivery) (subject, htmlBody, textBody string, err error) {
	var renderErr error
	switch row.Kind {
	case "alert":
		// An alert payload is a JSON array of CVE snapshots.
		var snaps []cveSnapshot
		if err := json.Unmarshal(row.Payload, &snaps); err != nil {
			return "", "", "", fmt.Errorf("unmarshal delivery payload: %w", err)
		}
		ruleName, ruleID, err := w.ruleIdentity(ctx, row)
		if err != nil {
			return "", "", "", err
		}
		subject, htmlBody, textBody, renderErr = RenderAlert(alertTemplateData(snaps, ruleName, ruleID, w.externalURL))
	case kindResolution:
		var items []resolutionSnapshot
		if err := json.Unmarshal(row.Payload, &items); err != nil {
			return "", "", "", fmt.Errorf("unmarshal delivery payload: %w", err)
		}
		ruleName, ruleID, err := w.ruleIdentity(ctx, row)
		if err != nil {
			return "", "", "", err
		}
		subject, htmlBody, textBody, renderErr = RenderResolution(resolutionTemplateData(items, ruleName, ruleID, w.externalURL))
	case "digest":
		var digest digestPayload
		if err := json.Unmarshal(row.Payload, &digest); err != nil {
			return "", "", "", fmt.Errorf("unmarshal delivery payload: %w", err)
		}
		reportName, err := w.reportName(ctx, row)
		if err != nil {
			return "", "", "", err
		}
		org, err := w.store.GetOrgByID(ctx, row.OrgID)
		if err != nil {
			return "", "", "", &storeError{op: "organization lookup", err: err}
		}
		orgName := "Organization"
		if org != nil {
			orgName = org.Name
		}
		subject, htmlBody, textBody, renderErr = RenderDigest(digestTemplateData(digest, reportName, orgName, w.externalURL))
	default:
		return "", "", "", &permanentDeliveryError{err: fmt.Errorf("unsupported delivery kind for email: %s", row.Kind)}
	}
	if renderErr != nil {
		return "", "", "", fmt.Errorf("render email template: %w", renderErr)
	}

	return subject, htmlBody, textBody, nil
}

// permanentDeliveryError wraps errors that should never be retried (config
// parse failures, missing recipients, etc.).
type permanentDeliveryError struct {
	err error
}

func (e *permanentDeliveryError) Error() string { return e.err.Error() }
func (e *permanentDeliveryError) Unwrap() error { return e.err }

// storeError is a failed database operation of a delivery attempt: the lookup of its
// channel or of a name its messages show, the renewal of its claim, or the record of an
// email's recipients. It says nothing about the channel or the receiver, so it is never
// permanent.
type storeError struct {
	op  string
	err error
}

func (e *storeError) Error() string { return fmt.Sprintf("%s failed: %v", e.op, e.err) }
func (e *storeError) Unwrap() error { return e.err }

// isPermanentDeliveryError returns true if the error is known to be permanent
// and retrying will never succeed, or that the delivery must not wait for a
// retry. Covers Go-level config errors (wrapped with permanentDeliveryError), an email
// for which no recipient is left to try, or whose sender or text the mail server refused
// for good, an instance with no mail server, a webhook 429 asking for a wait longer than
// maxRetryAfter, and, for a delivery to a channel of channelType "email" only, an SMTP 5xx
// code in the error's text. The string match is not applied to other channels: a webhook
// error's text can hold the same digits ("chunk 550 of 600: ... unexpected status 429").
// Nor is it applied to a storeError, whose text is the database's.
func isPermanentDeliveryError(err error, channelType string) bool {
	if err == nil {
		return false
	}
	if recipientsErr, ok := errors.AsType[*recipientsError](err); ok {
		return recipientsErr.permanent || len(recipientsErr.Waiting) == 0
	}
	var pe *permanentDeliveryError
	if errors.As(err, &pe) || errors.Is(err, ErrNoMailServer) {
		return true
	}
	var statusErr *StatusError
	if errors.As(err, &statusErr) && statusErr.retryAfterBeyondLimit() {
		return true
	}
	var storeErr *storeError
	if channelType != "email" || errors.As(err, &storeErr) {
		return false
	}
	// A mail server can refuse the connection or the sign-in with a 5xx reply, which the
	// mail library's error quotes.
	msg := err.Error()
	for _, code := range []string{"550 ", "551 ", "552 ", "553 ", "554 ", "555 "} {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return false
}

func (w *Worker) exhaust(ctx context.Context, row store.ClaimedDelivery, failure store.DeliveryFailure) {
	owned, err := w.store.ExhaustDelivery(ctx, row, failure)
	if err != nil {
		w.log.Error("exhaust delivery", "id", row.ID, "err", err)
	} else if !owned {
		w.logClaimLost(row, "failed")
	}
}

// release returns a claimed delivery to pending, due after delaySeconds, with no attempt
// counted and its chunk progress and recorded error kept, and logs msg at level with
// the delivery's ID and attrs.
func (w *Worker) release(ctx context.Context, row store.ClaimedDelivery, delaySeconds int, level slog.Level, msg string, attrs ...any) {
	owned, err := w.store.ReleaseDelivery(ctx, row, delaySeconds)
	if err != nil {
		w.log.Error("release delivery", "id", row.ID, "err", err)
		return
	}
	if !owned {
		w.logClaimLost(row, "released")
		return
	}
	w.log.Log(ctx, level, msg, append([]any{"id", row.ID}, attrs...)...)
}

// logClaimLost records that a delivery's result was not written because the row is no
// longer processing under this worker's claim: stuck-delivery recovery returned it to
// pending and another worker may have claimed it, a result was already recorded under
// this claim, or the row was deleted.
func (w *Worker) logClaimLost(row store.ClaimedDelivery, result string) {
	w.log.Warn("delivery no longer processing under this claim; result not recorded",
		"id", row.ID, "result", result, "claimed_at", row.ClaimedAt)
}

func (w *Worker) backoffSeconds(attempt int) int {
	base := float64(w.cfg.BackoffBaseSeconds)
	delay := base * math.Pow(2, float64(attempt-1))
	jitter := 0.5 + rand.Float64() //nolint:gosec // G404: jitter for backoff is not a security-sensitive operation
	return int(delay * jitter)
}

// retryDelaySeconds returns the delay before retrying a failed attempt, given the
// jittered backoff and the wait a receiver's 429 asked for (0 when none). When the wait
// is longer, the delay is the wait plus jitter of less than a quarter of it, so the
// deliveries one receiver rate-limited at once do not all retry in the same second; it
// is never shorter than the wait. Whether a wait is too long to retry at all is decided
// on the wait itself (StatusError.retryAfterBeyondLimit), before this.
func retryDelaySeconds(backoff, retryAfter int) int {
	if retryAfter <= backoff {
		return backoff
	}
	return retryAfter + rand.IntN(max(1, retryAfter/4)) //nolint:gosec // G404: jitter for retry timing is not a security-sensitive operation
}

// retryAfterSeconds returns the whole seconds, rounded up, that a receiver's 429 in err
// asked the sender to wait, or 0.
func retryAfterSeconds(err error) int {
	var statusErr *StatusError
	if !errors.As(err, &statusErr) {
		return 0
	}
	return int(math.Ceil(statusErr.RetryAfter.Seconds()))
}

func (w *Worker) semaphore(orgID uuid.UUID) chan struct{} {
	w.semsMu.Lock()
	defer w.semsMu.Unlock()
	if _, ok := w.sems[orgID]; !ok {
		w.sems[orgID] = make(chan struct{}, w.cfg.MaxConcurrentPerOrg)
	}
	w.semsLastUsed[orgID] = time.Now()
	return w.sems[orgID]
}

const semaphoreEvictionAge = 10 * time.Minute

// orgSlotWaitSeconds is how long a claimed delivery whose org had no free delivery slot
// waits, back in pending, before a claim can take it again.
const orgSlotWaitSeconds = 5

func (w *Worker) evictStaleSemaphores() {
	w.semsMu.Lock()
	defer w.semsMu.Unlock()
	cutoff := time.Now().Add(-semaphoreEvictionAge)
	for orgID, lastUsed := range w.semsLastUsed {
		if lastUsed.Before(cutoff) && len(w.sems[orgID]) == 0 {
			delete(w.sems, orgID)
			delete(w.semsLastUsed, orgID)
		}
	}
}

func (w *Worker) runStuckReset(ctx context.Context) {
	if err := w.store.ResetStuckDeliveries(ctx, w.cfg.StuckThreshold); err != nil {
		w.log.Error("reset stuck deliveries", "err", err)
	}
}

// runRecovery runs one pass of the recovery traversal: it starts a traversal when none
// is active, reads the next page of orphaned events and fans out each one. The cursor
// moves past every row read, whether its fan-out succeeded or not, so events that keep
// failing cannot hold the head of the scan; they are retried by the next traversal.
func (w *Worker) runRecovery(ctx context.Context) {
	if w.dispatcher == nil {
		return
	}
	if !w.recovery.active {
		bound, err := w.recoveryBound(ctx)
		if err != nil {
			w.log.Error("orphaned event recovery bound", "err", err)
			return
		}
		w.recovery = recoveryTraversal{active: true, bound: bound}
	}
	rows, err := w.orphanPage(ctx, w.recovery.cursorTime, w.recovery.cursorID, w.recovery.bound, w.recoveryPageSize)
	if err != nil {
		w.log.Error("orphaned event scan", "err", err)
		return
	}
	for _, row := range rows {
		if err := w.dispatcher.RecoverFanout(ctx, row.OrgID, row.ID); err != nil {
			w.log.Error("recovery fanout", "org_id", row.OrgID, "event_id", row.ID, "err", err)
		}
	}
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		w.recovery.cursorTime, w.recovery.cursorID = last.LastFiredAt, last.ID
	}
	if len(rows) < w.recoveryPageSize {
		w.recovery.active = false
	}
}

// retentionCheckInterval is the time between checks whether a retention cleanup is due.
const retentionCheckInterval = time.Hour

// checkAtStartAndEvery calls check at once and then every interval, until ctx ends.
func checkAtStartAndEvery(ctx context.Context, interval time.Duration, check func(context.Context)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// scheduleRetention enqueues a retention cleanup when the last completed one is
// retention.JobInterval old, whichever process ran it. The age is read from the
// database, so restarts do not put the cleanup off.
func (w *Worker) scheduleRetention(ctx context.Context) {
	if !w.cfg.RetentionEnabled {
		return
	}
	enqueued, err := w.store.EnqueueJobIfDue(ctx, retention.JobQueue, retention.JobLockKey, retention.JobInterval)
	if err != nil {
		if ctx.Err() == nil {
			w.log.Error("schedule retention cleanup", "err", err)
		}
		return
	}
	if enqueued {
		w.log.Info("enqueued retention cleanup job")
	}
}
