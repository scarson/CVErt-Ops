// ABOUTME: Sends a delivery to a Slack- or Teams-format webhook channel as paced chunks of CVEs, one message each.
// ABOUTME: Progress is recorded per chunk under the worker's claim, so a retry resumes at the first unsent chunk.
package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
)

// errClaimLost reports that a fenced write under the worker's claim changed no row:
// stuck-delivery recovery returned the delivery to pending and another claim may own
// it. The worker stops sending and records no result.
var errClaimLost = errors.New("delivery no longer processing under this claim")

// slackAttemptBudget is how long one attempt of a Slack delivery goes on starting
// chunks. Each chunk can take the 10s client timeout and a pacing slot, so a delivery
// of many chunks to a slow receiver would otherwise hold one of its org's delivery
// slots for minutes; at the budget it is returned to pending and a later claim sends
// the rest (PLAN.md §11.2, per-org concurrency limit). No pacing wait goes past the
// budget, so an attempt lasts at most the budget and one client timeout, which
// NewWorker keeps below the stuck-delivery threshold.
const slackAttemptBudget = 30 * time.Second

// teamsAttemptBudget is how long one attempt of a Teams delivery goes on starting
// chunks. It is shorter than the interval of teamsPacer, so an attempt sends one message
// and returns its org's delivery slot instead of sleeping in it until the next message
// may be sent. It is not zero: the pacer reads its clock after the attempt's deadline is
// set, so with no budget every slot would be past the deadline.
const teamsAttemptBudget = 5 * time.Second

// chunkedFormat is how a webhook format that sends several messages per delivery renders
// and paces them.
type chunkedFormat struct {
	cvesPerMessage int
	attemptBudget  time.Duration
	pacer          *destinationPacer
	render         func(kind string, payload []byte, title, baseURL string) ([][]byte, error)
}

// chunkedFormat returns the chunked form of a webhook format, and false for a format
// that sends the stored payload as one body.
func (w *Worker) chunkedFormat(format string) (chunkedFormat, bool) {
	switch format {
	case WebhookFormatSlack:
		return chunkedFormat{
			cvesPerMessage: slackCVEsPerMessage,
			attemptBudget:  slackAttemptBudget,
			pacer:          w.pacer,
			render:         slackMessages,
		}, true
	case WebhookFormatTeams:
		return chunkedFormat{
			cvesPerMessage: teamsCVEsPerMessage,
			attemptBudget:  teamsAttemptBudget,
			pacer:          w.teamsPacer,
			render:         teamsMessages,
		}, true
	default:
		return chunkedFormat{}, false
	}
}

// attemptBudgetUsedError reports that a chunked delivery stopped at its format's attempt
// budget with chunksLeft chunks not sent. It is not a failure. delaySeconds is how long the
// delivery waits in pending before a claim can take it again: until the pacing slot
// this attempt could not have, and at least one second.
type attemptBudgetUsedError struct {
	chunksLeft   int
	delaySeconds int
}

func (e *attemptBudgetUsedError) Error() string {
	return fmt.Sprintf("attempt time budget used with %d chunks left to send", e.chunksLeft)
}

// chunkError is the failure of one message of a chunked delivery. index counts from 1.
type chunkError struct {
	index, total int
	err          error
}

func (e *chunkError) Error() string {
	return fmt.Sprintf("chunk %d of %d: %v", e.index, e.total, e.err)
}

func (e *chunkError) Unwrap() error { return e.err }

// chunkDestination identifies where a chunked delivery's counted chunks went and how
// they were split: the lowercase hex SHA-256 of the channel's format, its URL and the
// format's number of CVEs per message. It is stored as chunks_destination, so progress is
// resumed only at the same format and URL, without storing the URL a second time, and
// progress counted under another chunk size starts over instead of resuming at a
// boundary that no longer matches.
func chunkDestination(cfg WebhookConfig, cvesPerMessage int) string {
	sum := sha256.Sum256([]byte(cfg.Format + "\n" + cfg.URL + "\n" + strconv.Itoa(cvesPerMessage)))
	return hex.EncodeToString(sum[:])
}

// deliverChunks sends a delivery to a channel whose format is f, one message per chunk
// of CVEs, in order, each waiting for its slot on f's per-URL pacer. Each chunk the
// receiver accepts is recorded in its own transaction before the next is sent, so a retry
// resumes with the first chunk not recorded. A chunk accepted but not recorded is sent
// again on the retry: delivery is at least once per chunk. A failed chunk returns a
// *chunkError naming it. errClaimLost means another claim owns the delivery: nothing
// more may be sent or written. Between a chunk's pacing slot and its send, the claim is
// renewed (store.RenewDeliveryClaim): a renewal refused means errClaimLost and the
// chunk is not sent, and a renewal that fails is a *chunkError for a chunk not sent.
// Each chunk's request has a deadline outboundClientTimeout after its renewal began, so a
// worker that stalls between the renewal and the send until the deadline has passed
// sends nothing for that chunk. Every chunk's pacing wait has the attempt's deadline,
// f.attemptBudget after it began, read on the pacer's clock: a chunk whose slot is
// after the deadline is not sent, and an *attemptBudgetUsedError is returned. So an
// attempt does not wait for a slot past its budget, and a stuck-delivery reset cannot
// hand the delivery to another claim while this attempt still waits to send. An
// attempt sends no chunk only when other messages to its URL take every slot until
// the deadline.
func (w *Worker) deliverChunks(ctx context.Context, row store.ClaimedDelivery, cfg WebhookConfig, f chunkedFormat) error {
	var title string
	var err error
	if row.Kind == "digest" {
		title, err = w.reportName(ctx, row)
	} else {
		title, _, err = w.ruleIdentity(ctx, row)
	}
	if err != nil {
		return err
	}
	messages, err := f.render(row.Kind, row.Payload, title, w.externalURL)
	if err != nil {
		return &permanentDeliveryError{err: fmt.Errorf("render %s messages: %w", cfg.Format, err)}
	}

	destination := chunkDestination(cfg, f.cvesPerMessage)
	alreadySent, owned, err := w.store.BeginChunkedDelivery(ctx, row, destination)
	if err != nil {
		return err
	}
	if !owned {
		return errClaimLost
	}

	// When alreadySent covers every message, all were sent but the result was not
	// recorded; nothing is sent and the delivery completes.
	total := len(messages)
	deadline := f.pacer.clock.Now().Add(f.attemptBudget)
	for k := alreadySent; k < total; k++ {
		number := k + 1
		if err := f.pacer.Wait(ctx, cfg.URL, deadline); err != nil {
			var late *slotAfterDeadlineError
			if errors.As(err, &late) {
				return &attemptBudgetUsedError{
					chunksLeft:   total - k,
					delaySeconds: max(1, int(math.Ceil(late.wait.Seconds()))),
				}
			}
			return &chunkError{index: number, total: total, err: err}
		}
		// A worker can stall after its slot is granted for longer than the stuck
		// threshold; the renewal tells it whether it still owns the delivery before it
		// sends, and restarts the stuck clock at the send.
		if err := w.renewAndSendChunk(ctx, row, cfg, messages[k]); err != nil {
			if errors.Is(err, errClaimLost) {
				return errClaimLost
			}
			return &chunkError{index: number, total: total, err: err}
		}
		owned, err := w.recordChunkSent(ctx, row, destination, number)
		if err != nil {
			return &chunkError{index: number, total: total, err: fmt.Errorf("record progress: %w", err)}
		}
		if !owned {
			return errClaimLost
		}
	}
	return nil
}

// renewAndSendChunk renews the worker's claim on row and then sends one message of a
// chunked delivery. The request's deadline, outboundClientTimeout, is set before the
// renewal, so the request cannot outlive the claim the renewal confirmed, even when the
// worker's client has no timeout of its own. A worker that stalls after the renewal
// until the deadline has passed sends nothing: the stuck threshold is longer than the
// timeout, so its claim may already belong to another worker. It returns errClaimLost
// when the renewal is refused; any other error means the message was not sent or the
// receiver did not accept it.
func (w *Worker) renewAndSendChunk(ctx context.Context, row store.ClaimedDelivery, cfg WebhookConfig, message []byte) error {
	sendCtx, cancel := context.WithTimeout(ctx, w.chunkTimeout)
	defer cancel()
	owned, err := w.renewClaim(ctx, row)
	if err != nil {
		return fmt.Errorf("renew claim: %w", err)
	}
	if !owned {
		return errClaimLost
	}
	if err := sendCtx.Err(); err != nil {
		return fmt.Errorf("request not sent: %w", err)
	}
	return Send(sendCtx, w.client, cfg, message)
}
