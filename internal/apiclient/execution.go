// ABOUTME: Policy (immutable retry, wait and split rules) and Execution (one command or tool call's context and wait budget).
// ABOUTME: A caller builds one Execution and passes it to every operation call of that command or tool call.
package apiclient

import "context"

// Policy says how the client reacts to rate limits, busy slots and check time
// limits. A Policy is a value: an Execution keeps its own copy.
type Policy struct{}

// Execution is one CLI command or one MCP tool call: the context that bounds
// every request, wait and split of it, and the policy it follows.
type Execution struct {
	ctx    context.Context
	policy Policy
}

// NewExecution starts an execution under ctx with policy p.
func NewExecution(ctx context.Context, p Policy) *Execution {
	return &Execution{ctx: ctx, policy: p}
}
