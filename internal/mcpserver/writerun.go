// ABOUTME: How a write tool call runs: one wrapper Execution that records whether a request was handed to the
// ABOUTME: transport, then a result that never reports a write that may have happened as refused, retryable or done.
package mcpserver

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// codeWriteOutcomeUnknown marks an error result of a write whose request was sent and whose
// outcome the tool cannot confirm: the caller lists the items before writing again.
const codeWriteOutcomeUnknown = "write_outcome_unknown"

// Fixed messages of a tool call whose handler panicked. They never repeat the panic's value.
const (
	toolPanicMessage            = "The tool failed with an unexpected internal error."
	writePanicBeforeSendMessage = "The tool failed with an unexpected internal error before sending any request. Nothing was changed."
)

// outcomeAlreadyPresent is the log outcome of an add the API refused because the item was
// already there: a success of the tool that changed nothing.
var outcomeAlreadyPresent = outcome{kind: "already_present"}

// writeOutcome is what a write tool's body returns, for runWrite to present.
type writeOutcome struct {
	op apiclient.Operation
	// value is the result shown when the write succeeded or found its item present.
	value any
	// duplicate is true when the API refused an add because the item was already there.
	duplicate bool
	// status and requestID are those of the answer that gave value.
	status    int
	requestID string
	// err is the wrapper's error.
	err error
	// refused is set when the tool refused the input before any request.
	refused *errorBody
}

// dispatchRecorder is the org pacer of one write tool call: it asks for no delay, and counts
// the requests the client handed to the transport (the client calls Sent just before each
// hand-over). Both write operations are charged to the org's rate limit, so the client asks
// it about each of them.
type dispatchRecorder struct {
	sends atomic.Int64
}

func (d *dispatchRecorder) Delay(time.Time) time.Duration { return 0 }

func (d *dispatchRecorder) Sent(time.Time) { d.sends.Add(1) }

// runWrite executes one write tool call as run executes a read, with three differences. The
// call is refused at entry once its context or the clock has passed its deadline, or the outer
// request has ended. The execution's policy records the hand-over of each request to the
// transport. And the result is decided by writeResult, which reads the returned error before
// the call's end, so a write that may have happened is never reported as a deadline or a
// cancellation that invites a retry.
//
// The execution's policy also runs call.BeforeAttempt before every attempt; a lane's grant is
// not a dispatch, which only the recorder counts. A panic in the call is recovered here, where
// the recorder is seen: once a request was handed to the transport the result is
// write_outcome_unknown, and before that a fixed internal error that says nothing was sent.
// logPanic writes one ERROR record with the panic's type and stack, never its value, and the
// call's context and every attempt's resources are released as the panic unwinds.
func (c *Catalog) runWrite(ctx context.Context, name string, call Call, body func(exec *apiclient.Execution) writeOutcome) (res *mcp.CallToolResult) {
	start := time.Now()
	ctx, done := c.callContext(ctx, call)
	defer done()
	dispatch := &dispatchRecorder{}
	var out outcome
	defer func() {
		if v := recover(); v != nil {
			c.logPanic(ctx, name, call, v)
			res, out = c.writePanicResult(name, dispatch.sends.Load() > 0)
			c.logCall(ctx, name, call, out, start)
		}
	}()
	if err := c.callEnded(ctx, call); err != nil {
		res, out = errorOutcome(describeError(ctx, err))
	} else {
		policy := apiclient.MCPPolicy()
		policy.OrgPacer = dispatch
		policy.BeforeAttempt = call.BeforeAttempt
		w := body(apiclient.NewExecution(ctx, policy))
		res, out = c.writeResult(ctx, call, w, dispatch.sends.Load() > 0)
	}
	c.logCall(ctx, name, call, out, start)
	return res
}

// writePanicResult is the result of the write tool name whose call panicked, with a request
// handed to the transport when dispatched.
func (c *Catalog) writePanicResult(name string, dispatched bool) (*mcp.CallToolResult, outcome) {
	if !dispatched {
		return errorOutcome(errorBody{Kind: kindInternal, Message: writePanicBeforeSendMessage})
	}
	var op apiclient.Operation
	if i := slices.IndexFunc(c.defs, func(def toolDef) bool { return def.write && def.tool.Name == name }); i >= 0 {
		op = c.defs[i].routes[0].operation
	}
	return errorOutcome(errorBody{Kind: kindInternal, Code: codeWriteOutcomeUnknown, Operation: string(op), Message: writeUnknownMessage(op)})
}

// writeResult presents w, a write whose request was handed to the transport when dispatched:
//   - an input refused before any request is the ordinary error;
//   - an add whose item was already present is a success, also when the call ended while it
//     was presented: the API's answer proves the add created nothing;
//   - a confirmed success is rendered and then shown, unless the call has ended by then: the
//     caller may never see it, so it is an unknown outcome;
//   - an error before any request was sent is the ordinary error, deadline and cancellation
//     included: nothing was sent, so nothing can have changed;
//   - an error that leaves a sent write's outcome unknown is an error with code
//     write_outcome_unknown and the advice to list the items first;
//   - any other error after sending is a refusal the API answered (such as 404, 409 or 429),
//     or a certificate refused before the transport sent anything, kept as the wrapper returned
//     it whatever the call's end.
func (c *Catalog) writeResult(ctx context.Context, call Call, w writeOutcome, dispatched bool) (*mcp.CallToolResult, outcome) {
	switch {
	case w.refused != nil:
		return errorOutcome(*w.refused)
	case w.err == nil && w.duplicate:
		res, out := renderOutcome(w.value)
		if !res.IsError {
			out = outcomeAlreadyPresent
			out.status, out.problemType = w.status, apiclient.ProblemTypeWatchlistItemExists
		}
		return res, out
	case w.err == nil:
		// Rendered first, then judged: the call can end while the result is encoded, as the read
		// path judges a success after its body has rendered it.
		res, out := renderOutcome(w.value)
		if ended := c.callEnded(ctx, call); ended != nil {
			return errorOutcome(errorBody{Kind: describeError(ctx, ended).Kind, Code: codeWriteOutcomeUnknown, Operation: string(w.op),
				Status: w.status, RequestID: w.requestID, Message: writeUnknownMessage(w.op)})
		}
		return res, out
	case !dispatched:
		return errorOutcome(c.describeCallError(ctx, w.err))
	case writeOutcomeUnknown(w.err):
		b := describeError(context.WithoutCancel(ctx), w.err)
		// A request that got no answer takes the call's end as its kind when the call has
		// ended; an answer received keeps its own kind.
		if _, noAnswer := w.err.(*apiclient.TransportError); noAnswer || isContextError(w.err) {
			if ended := c.callEnded(ctx, call); ended != nil {
				b.Kind = describeError(ctx, ended).Kind
			}
		}
		if b.Operation == "" {
			b.Operation = string(w.op)
		}
		b.Code, b.Message = codeWriteOutcomeUnknown, writeUnknownMessage(w.op)
		return errorOutcome(b)
	default:
		return errorOutcome(describeError(context.WithoutCancel(ctx), w.err))
	}
}

// writeOutcomeUnknown reports whether err, returned after a write's request was sent, leaves
// its outcome unknown: apiclient.WriteOutcomeUnknown, and also any error that is not an answer
// the API gave, such as the end of the call's context. A certificate that was refused is neither:
// the transport took the request and never sent it.
func writeOutcomeUnknown(err error) bool {
	if apiclient.WriteOutcomeUnknown(err) {
		return true
	}
	if apiclient.CertificateFault(err) != "" {
		return false
	}
	switch err.(type) {
	case *apiclient.Problem, *apiclient.RedirectError, *apiclient.BodyTooLargeError, *apiclient.InputError, *apiclient.AttemptRefusedError:
		return false
	}
	return true
}

// isContextError reports whether err is a context's end, not a typed error of the client.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// writeUnknownMessage is the advice of an unknown outcome of op, in place of the advice to
// retry that a read's deadline or transport failure carries.
func writeUnknownMessage(op apiclient.Operation) string {
	const reconcile = " If list_watchlist_items reports continuation_unavailable, a missing item on that incomplete listing proves nothing: " +
		"check through GET /api/v1/orgs/{org_id}/watchlists/{id}/items, or treat the outcome as unresolved. " +
		"An absent item shows the current state, not who removed it."
	if op == apiclient.OpDeleteWatchlistItem {
		return "The outcome of this removal is unknown: the request was sent and the server may have removed the item. " +
			"Do not send it again yet: list the watchlist's items with list_watchlist_items, every page, and look for this item ID." + reconcile
	}
	return "The outcome of this add is unknown: the request was sent and the server may have added the item. " +
		"Do not send it again yet: list the watchlist's items with list_watchlist_items, every page, and look for this exact item " +
		"(its type and value)." + reconcile
}
