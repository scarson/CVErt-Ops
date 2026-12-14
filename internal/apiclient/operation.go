// ABOUTME: The operations the client calls, named by their operationId in openapi.json, with each one's limits and rules.
// ABOUTME: Exports the two response byte limits the in-process transport of the MCP endpoint caps handler output with.
package apiclient

import "time"

// Response body limits. A body longer than its operation's limit is refused
// with *BodyTooLargeError; the read takes one byte past the limit to see it.
const (
	// MaxCheckResponseBytes bounds the body of a check-components response.
	MaxCheckResponseBytes int64 = 64 << 20
	// MaxResponseBytes bounds the body of every other response.
	MaxResponseBytes int64 = 16 << 20
)

// RequestTimeout bounds one attempt, from sending to the end of the body. It
// covers the check endpoint's 30-second limit and its 30-second write deadline.
// It can shorten the caller's context deadline and never extends it.
const RequestTimeout = 60 * time.Second

// Operation names one API operation by its operationId in openapi.json.
type Operation string

// The operations this client calls.
const (
	OpWhoami                   Operation = "whoami"
	OpListCVEs                 Operation = "list-cves"
	OpGetCVE                   Operation = "get-cve"
	OpGetCVESources            Operation = "get-cve-sources"
	OpGetCVEFixStatus          Operation = "get-cve-fix-status"
	OpCheckComponents          Operation = "check-components"
	OpListAlertEvents          Operation = "list-alert-events"
	OpListAlertRules           Operation = "list-alert-rules"
	OpValidateAlertRule        Operation = "validate-alert-rule"
	OpDryRunUnsavedAlertRule   Operation = "dry-run-unsaved-alert-rule"
	OpDryRunAlertRule          Operation = "dry-run-alert-rule"
	OpListWatchlists           Operation = "list-watchlists"
	OpGetWatchlist             Operation = "get-watchlist"
	OpListWatchlistItems       Operation = "list-watchlist-items"
	OpCreateWatchlistItem      Operation = "create-watchlist-item"
	OpReplaceWatchlistItems    Operation = "replace-watchlist-items"
	OpReplaceWatchlistCVEItems Operation = "replace-watchlist-cve-items"
	OpDeleteWatchlistItem      Operation = "delete-watchlist-item"
)

// Operations returns every operation this client calls.
func Operations() []Operation {
	return []Operation{
		OpWhoami, OpListCVEs, OpGetCVE, OpGetCVESources, OpGetCVEFixStatus,
		OpCheckComponents, OpListAlertEvents, OpListAlertRules, OpValidateAlertRule,
		OpDryRunUnsavedAlertRule, OpDryRunAlertRule, OpListWatchlists, OpGetWatchlist,
		OpListWatchlistItems, OpCreateWatchlistItem, OpReplaceWatchlistItems,
		OpReplaceWatchlistCVEItems, OpDeleteWatchlistItem,
	}
}

// ResponseLimit returns the largest response body the operation accepts.
func (op Operation) ResponseLimit() int64 {
	if op == OpCheckComponents {
		return MaxCheckResponseBytes
	}
	return MaxResponseBytes
}

// OrgRateLimited reports whether a request of the operation is charged to the
// org's rate limit bucket: every org route, and a key's whoami call. The /cves
// routes are outside the org limiter.
func (op Operation) OrgRateLimited() bool {
	switch op {
	case OpListCVEs, OpGetCVE, OpGetCVESources, OpGetCVEFixStatus:
		return false
	default:
		return true
	}
}

// replayable reports whether a request that failed to connect may be sent once
// more: a repeat must give the same answer. That holds for GET, PUT, the check
// POST and the three rule POSTs, which change nothing. A watchlist item POST
// is not replayed, and neither is DELETE, whose repeat after a success answers
// 404, which cannot be told from a wrong ID.
func (op Operation) replayable() bool {
	switch op {
	case OpCreateWatchlistItem, OpDeleteWatchlistItem:
		return false
	default:
		return true
	}
}
