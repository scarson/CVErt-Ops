// ABOUTME: Sends a delivery to a Slack-format webhook channel as paced chunks of at most 20 CVEs.
// ABOUTME: Progress is recorded per chunk under the worker's claim, so a retry resumes at the first unsent chunk.
package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
// the rest (PLAN.md §11.2, per-org concurrency limit).
const slackAttemptBudget = 30 * time.Second

// attemptBudgetUsedError reports that a chunked delivery stopped at slackAttemptBudget
// with chunksLeft chunks not sent. It is not a failure.
type attemptBudgetUsedError struct {
	chunksLeft int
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
// number of CVEs per message. It is stored as chunks_destination, so progress is
// resumed only at the same format and URL, without storing the URL a second time, and
// progress counted under another chunk size starts over instead of resuming at a
// boundary that no longer matches.
func chunkDestination(cfg WebhookConfig) string {
	sum := sha256.Sum256([]byte(cfg.Format + "\n" + cfg.URL + "\n" + strconv.Itoa(slackCVEsPerMessage)))
	return hex.EncodeToString(sum[:])
}

// deliverSlack sends a delivery to a Slack-format channel, one message per chunk of
// CVEs, in order, each waiting for its slot on the per-URL pacer. Each chunk Slack
// accepts is recorded in its own transaction before the next is sent, so a retry
// resumes with the first chunk not recorded. A chunk accepted but not recorded is sent
// again on the retry: delivery is at least once per chunk. A failed chunk returns a
// *chunkError naming it. errClaimLost means another claim owns the delivery: nothing
// more may be sent or written. No chunk after the attempt's first is started once the
// attempt has run for slackAttemptBudget, read on the pacer's clock; then an
// *attemptBudgetUsedError is returned. Every attempt sends at least one chunk, so
// each makes progress.
func (w *Worker) deliverSlack(ctx context.Context, row store.ClaimedDelivery, cfg WebhookConfig) error {
	var title string
	if row.Kind == "digest" {
		title = w.reportName(ctx, row)
	} else {
		title, _ = w.ruleIdentity(ctx, row)
	}
	messages, err := slackMessages(row.Kind, row.Payload, title, w.externalURL)
	if err != nil {
		return &permanentDeliveryError{err: fmt.Errorf("render slack messages: %w", err)}
	}

	destination := chunkDestination(cfg)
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
	clock := w.pacer.clock
	start := clock.Now()
	for k := alreadySent; k < total; k++ {
		if k > alreadySent && clock.Now().Sub(start) >= slackAttemptBudget {
			return &attemptBudgetUsedError{chunksLeft: total - k}
		}
		number := k + 1
		if err := w.pacer.Wait(ctx, cfg.URL); err != nil {
			return &chunkError{index: number, total: total, err: err}
		}
		if err := Send(ctx, w.client, cfg, messages[k]); err != nil {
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
