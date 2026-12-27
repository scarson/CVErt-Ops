// ABOUTME: Test-only hooks into Worker internals for the notify_test package.
// ABOUTME: They replace the Slack and Teams pacers, take, record or hook its slots, swap the logger, run one claim tick, hook or fail a channel lookup, fail a progress write or claim renewal, hook a renewal, shorten chunk requests and the claim and digest ticks, end the waits of failed digest reports, replace recovery's page size, bound and page source, and read recovery's traversal state.
package notify

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// PacerClock is the clock a pacer reads and waits on.
type PacerClock = pacerClock

// UseSlackPacer makes w pace Slack messages with a pacer of its own, spaced interval
// apart on clock, in place of the process-wide one.
func UseSlackPacer(w *Worker, interval time.Duration, clock PacerClock) {
	w.pacer = newDestinationPacer(interval, clock)
}

// UseTeamsPacer makes w pace Teams messages with a pacer of its own, at the interval of
// the process-wide one, on clock.
func UseTeamsPacer(w *Worker, clock PacerClock) {
	w.teamsPacer = newDestinationPacer(teamsPacer.interval, clock)
}

// RecordSlackGrants makes w's Slack pacer record each slot it grants and returns a
// function listing them in the order granted.
func RecordSlackGrants(w *Worker) func() []PacerGrant {
	return recordGrants(w.pacer)
}

// TakeSlackSlot takes the slot for url on w's Slack pacer that is free at its clock's
// reading, as another message to url would, so the next message to url must wait an
// interval for its slot.
func TakeSlackSlot(w *Worker, url string) error {
	return w.pacer.Wait(context.Background(), url, w.pacer.clock.Now())
}

// BeforeChannelLookup makes w call fn before each lookup of a delivery's channel, with the
// lookup's context and its number, counted from 1. An error from fn is the lookup's error;
// otherwise the lookup goes to the store.
func BeforeChannelLookup(w *Worker, fn func(ctx context.Context, lookup int) error) {
	lookUp := w.lookUpChannel
	var calls atomic.Int64
	w.lookUpChannel = func(ctx context.Context, id uuid.UUID) (*store.NotificationChannelForDeliveryRow, error) {
		if err := fn(ctx, int(calls.Add(1))); err != nil {
			return nil, err
		}
		return lookUp(ctx, id)
	}
}

// FailChunkProgressOnce makes the first write of chunk number chunk's progress by w
// fail with err, after the chunk has been sent. Other writes go to the store.
func FailChunkProgressOnce(w *Worker, chunk int, err error) {
	record := w.recordChunkSent
	var failed atomic.Bool
	w.recordChunkSent = func(ctx context.Context, claim store.ClaimedDelivery, destination string, sent int) (bool, error) {
		if sent == chunk && failed.CompareAndSwap(false, true) {
			return false, err
		}
		return record(ctx, claim, destination, sent)
	}
}

// FailRecipientsRecord makes w's writes of an email's recipients fail with err, after the
// email has been sent.
func FailRecipientsRecord(w *Worker, err error) {
	w.recordRecipients = func(context.Context, store.ClaimedDelivery, []string, []string) (bool, error) {
		return false, err
	}
}

// SetEmailTimeout sets how long after an email's rendering w's sending of it must end.
func SetEmailTimeout(w *Worker, d time.Duration) { w.emailTimeout = d }

// EmailSendToEachWithin is EmailSendToEach with these limits for asking about recipients
// and for the exchanges of the envelope, the message and the QUIT.
func EmailSendToEachWithin(ctx context.Context, cfg SmtpConfig, askRecipients, envelope, message, quit time.Duration, recipients []string) EmailOutcome {
	limits := defaultEmailTimeLimits
	limits.askRecipients, limits.envelope, limits.message, limits.quit = askRecipients, envelope, message, quit
	return emailSendToEach(ctx, cfg, limits, recipients, "Subject", "<p>Text</p>", "Text")
}

// EmailSendSignedInWithin is EmailSend with this limit for connecting and signing in.
func EmailSendSignedInWithin(ctx context.Context, cfg SmtpConfig, dial time.Duration, recipient string) error {
	limits := defaultEmailTimeLimits
	limits.dial = dial
	return emailSendToEach(ctx, cfg, limits, []string{recipient}, "Subject", "<p>Text</p>", "Text").Err()
}

// MailServerAddress returns the host and port that an email under cfg goes to.
func MailServerAddress(cfg SmtpConfig) (string, error) {
	c, err := newMailClient(cfg)
	if err != nil {
		return "", err
	}
	return c.ServerAddr(), nil
}

// AfterSlackGrant makes w's Slack pacer call fn when it grants its grant-th slot,
// counted from 1, before the message granted the slot goes on. fn runs under the
// pacer's mutex, so it must not ask w's pacer for a slot.
func AfterSlackGrant(w *Worker, grant int, fn func()) {
	granted := 0 // guarded by the pacer's mutex
	w.pacer.granted = func(string, time.Time) {
		granted++
		if granted == grant {
			fn()
		}
	}
}

// FailClaimRenewalOnce makes w's renewal-th renewal of a claim, counted from 1, fail
// with err. Other renewals go to the store.
func FailClaimRenewalOnce(w *Worker, renewal int, err error) {
	renew := w.renewClaim
	var calls atomic.Int64
	w.renewClaim = func(ctx context.Context, claim store.ClaimedDelivery) (bool, error) {
		if calls.Add(1) == int64(renewal) {
			return false, err
		}
		return renew(ctx, claim)
	}
}

// AfterClaimRenewal makes w call fn after its renewal-th renewal of a claim, counted
// from 1, when the store confirmed the claim, before the chunk is sent.
func AfterClaimRenewal(w *Worker, renewal int, fn func()) {
	renew := w.renewClaim
	var calls atomic.Int64
	w.renewClaim = func(ctx context.Context, claim store.ClaimedDelivery) (bool, error) {
		owned, err := renew(ctx, claim)
		if calls.Add(1) == int64(renewal) && owned && err == nil {
			fn()
		}
		return owned, err
	}
}

// SetChunkRequestTimeout makes each chunk request of w's Slack deliveries end timeout
// after its claim renewal began, in place of the webhook client timeout.
func SetChunkRequestTimeout(w *Worker, timeout time.Duration) {
	w.chunkTimeout = timeout
}

// SetTickIntervals makes w's Start claim deliveries every claim and start a digest run
// every digest.
func SetTickIntervals(w *Worker, claim, digest time.Duration) {
	w.claimInterval, w.digestInterval = claim, digest
}

// DigestReportsPerTick is digestReportsPerTick.
const DigestReportsPerTick = digestReportsPerTick

// EndDigestRetryWaits ends the wait of every report whose digest run by w failed.
func EndDigestRetryWaits(w *Worker) {
	now := time.Now()
	for id, retry := range w.digestRetries {
		retry.notBefore = now
		w.digestRetries[id] = retry
	}
}

// SetRecoveryPageSize makes each recovery pass of w read at most size orphaned events.
// It panics when size is below 1: no page would then be short, so a traversal would
// never end.
func SetRecoveryPageSize(w *Worker, size int) {
	if size < 1 {
		panic(fmt.Sprintf("notify.SetRecoveryPageSize: size must be at least 1, got %d", size))
	}
	w.recoveryPageSize = size
}

// SetRecoveryBound makes w's recovery passes read their bound from bound in place of the
// store's AlertRecoveryBound.
func SetRecoveryBound(w *Worker, bound func(ctx context.Context) (time.Time, error)) {
	w.recoveryBound = bound
}

// SetOrphanPage makes w's recovery passes read orphaned events from page in place of the
// store's OrphanedAlertEvents.
func SetOrphanPage(w *Worker, page func(ctx context.Context, cursorTime time.Time, cursorID uuid.UUID, bound time.Time, limit int) ([]generated.OrphanedAlertEventsRow, error)) {
	w.orphanPage = page
}

// RecoveryTraversalState is the state of a Worker's recovery traversal after a pass:
// whether a traversal is active, its bound, and its cursor.
type RecoveryTraversalState struct {
	Active     bool
	Bound      time.Time
	CursorTime time.Time
	CursorID   uuid.UUID
}

// RecoveryTraversal returns the state of w's recovery traversal. Call it from the
// goroutine that runs w's recovery passes.
func RecoveryTraversal(w *Worker) RecoveryTraversalState {
	return RecoveryTraversalState{
		Active:     w.recovery.active,
		Bound:      w.recovery.bound,
		CursorTime: w.recovery.cursorTime,
		CursorID:   w.recovery.cursorID,
	}
}

// OutboundClientTimeout bounds one webhook or SSO request.
const OutboundClientTimeout = outboundClientTimeout

// SlackChunkDestination is the chunks_destination value a Slack delivery to url records.
func SlackChunkDestination(url string) string {
	return chunkDestination(WebhookConfig{URL: url, Format: WebhookFormatSlack}, slackCVEsPerMessage)
}

// StartClaim runs one claim tick of w and returns once every claimed delivery has been
// started or released, without waiting for the deliveries to finish.
func StartClaim(ctx context.Context, w *Worker) {
	w.runClaim(ctx)
}

// WaitForDeliveries returns when every delivery w has started has finished.
func WaitForDeliveries(w *Worker) {
	w.wg.Wait()
}

// LogCapture holds what a Worker logged, one text record per line.
type LogCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *LogCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

// String returns everything logged so far.
func (c *LogCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// Logged reports whether one record has level, message msg and every attr. An attr is
// written key=value, as the text handler writes it: a value with spaces is quoted.
func (c *LogCapture) Logged(level slog.Level, msg string, attrs ...string) bool {
	wantMsg := "msg=" + msg
	if strings.ContainsAny(msg, " =\"") {
		wantMsg = "msg=" + strconv.Quote(msg)
	}
	for line := range strings.SplitSeq(c.String(), "\n") {
		if !strings.Contains(line, " level="+level.String()+" ") || !strings.Contains(line, " "+wantMsg) {
			continue
		}
		found := true
		for _, attr := range attrs {
			if !strings.Contains(line, " "+attr) {
				found = false
				break
			}
		}
		if found {
			return true
		}
	}
	return false
}

// CaptureLog makes w log every level, as text, to the returned LogCapture instead of
// the default logger, so a test can check the warnings it expects.
func CaptureLog(w *Worker) *LogCapture {
	c := &LogCapture{}
	w.log = slog.New(slog.NewTextHandler(c, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return c
}
