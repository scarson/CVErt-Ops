// ABOUTME: The MCP tool catalog: the tools built once, the eligibility rule that offers each to a
// ABOUTME: caller by effective role and key scope, and registration on a per-request SDK server.
package mcpserver

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// ToolWhoami is the name of the tool that describes the calling key.
const ToolWhoami = "whoami"

// ToolCallTimeout bounds one tool call: every request, wait and retry of it.
// It is below the tool time limits of the agent hosts, so the caller gets this
// package's explanation rather than the host's timeout.
const ToolCallTimeout = 50 * time.Second

// Effective org roles, lowest first, and the key scopes, as the API names them.
var roleRank = map[string]int{"viewer": 1, "member": 2, "admin": 3, "owner": 4}

const (
	scopeFull  = "full"
	scopeWatch = "watch"
)

// Caller is the identity a tool call acts with, established by the endpoint from the
// authenticated key.
type Caller struct {
	OrgID uuid.UUID
	// Role is the effective org role: the key's role capped to its creator's current role.
	Role string
	// KeyScope is the key's scope: full or watch.
	KeyScope string
}

// Deployment is what the catalog is built from once, for the endpoint's lifetime.
type Deployment struct {
	// WriteTools names the write tools the deployment offers. Every name must be a
	// write tool of the catalog.
	WriteTools []string
	// WebBaseURL is the base of the web UI's links.
	WebBaseURL string
	// Version is the server's version, given to clients as the implementation version.
	Version string
	// Logger receives one line per tool call; nil means slog.Default().
	Logger *slog.Logger
}

// Call is one MCP request's input to its tools: the API client with the caller's key, the
// caller's identity, and the plain values the log line carries.
type Call struct {
	Client *apiclient.Client
	Caller Caller
	// KeyID and RequestID identify the key and the outer HTTP request in the log line.
	KeyID     string
	RequestID string
	// Disconnect is ended when the outer HTTP request ends. Only its cancellation is read:
	// a tool call is cancelled with it, whatever the protocol revision. Nil means none.
	Disconnect context.Context
}

// apiRoute is one API route a tool calls, with who may call it: the route's minimum
// effective role, and whether it is on the watch scope's allow-list.
type apiRoute struct {
	operation apiclient.Operation
	minRole   string
	watch     bool
}

// toolDef is one tool: its definition, built once with its input schema, the routes it
// calls, and how its handler is added to a server.
type toolDef struct {
	tool   *mcp.Tool
	routes []apiRoute
	write  bool
	// guardArguments marks a read tool whose refused arguments writeInputGuard replaces, as
	// it replaces every write tool's: its arguments can hold text a caller pasted by mistake.
	guardArguments bool
	add            func(c *Catalog, s *mcp.Server, t *mcp.Tool, call Call)
}

// Catalog holds every tool, in the fixed order they are listed. It is safe for concurrent
// use: nothing in it changes after NewCatalog.
type Catalog struct {
	defs        []toolDef
	writeNamed  map[string]bool
	webBaseURL  string
	version     string
	logger      *slog.Logger
	callTimeout time.Duration
	// now reads the clock that decides whether a call's deadline has passed.
	now func() time.Time
}

// NewCatalog builds the catalog once. Each tool's input schema is built once, at package
// initialisation, and the same pointer is registered on every request's server: the SDK's
// schema cache keys an explicit schema by pointer and never evicts. A name in d.WriteTools
// that is not a write tool is refused.
func NewCatalog(d Deployment) (*Catalog, error) {
	return newCatalog(d, catalogTools())
}

// catalogTools returns every tool, in the order they are listed.
func catalogTools() []toolDef {
	return []toolDef{whoamiTool(), searchAdvisoriesTool(), getAdvisoryTool(), getFixStatusTool(), checkComponentsTool(),
		listAlertEventsTool(), listWatchlistsTool(), listWatchlistItemsTool(), listRulesTool(), validateRuleTool(), dryRunRuleTool(),
		addWatchlistItemTool(), removeWatchlistItemTool()}
}

// newCatalog builds a catalog of defs. A route whose minimum role is not a role is refused:
// eligibility would otherwise read it as the lowest rank and offer the tool to everyone.
func newCatalog(d Deployment, defs []toolDef) (*Catalog, error) {
	for _, def := range defs {
		for _, r := range def.routes {
			if _, ok := roleRank[r.minRole]; !ok {
				return nil, fmt.Errorf("mcpserver: tool %s declares route %s with minimum role %q, which is not a role", def.tool.Name, r.operation, r.minRole)
			}
		}
	}
	c := &Catalog{
		defs:        defs,
		writeNamed:  map[string]bool{},
		webBaseURL:  d.WebBaseURL,
		version:     d.Version,
		logger:      d.Logger,
		callTimeout: ToolCallTimeout,
		now:         time.Now,
	}
	if c.logger == nil {
		c.logger = slog.Default()
	}
	for _, name := range d.WriteTools {
		i := slices.IndexFunc(c.defs, func(def toolDef) bool { return def.tool.Name == name })
		if i < 0 || !c.defs[i].write {
			return nil, fmt.Errorf("mcpserver: %q is not a write tool", name)
		}
		c.writeNamed[name] = true
	}
	return c, nil
}

// Implementation describes the server to MCP clients.
func (c *Catalog) Implementation() *mcp.Implementation {
	return &mcp.Implementation{Name: "cvert-ops", Version: c.version}
}

// Offered returns the tools the caller is offered, in the catalog's order.
func (c *Catalog) Offered(caller Caller) []*mcp.Tool {
	var tools []*mcp.Tool
	for _, def := range c.defs {
		if c.offers(def, caller) {
			tools = append(tools, def.tool)
		}
	}
	return tools
}

// offers reports whether def is offered to caller: every route the tool calls is open to
// the caller's effective role and, for a watch key, on the watch allow-list; a write tool
// is also named by the deployment and needs an effective role of member or above. An
// effective role or scope the catalog does not know offers nothing.
func (c *Catalog) offers(def toolDef, caller Caller) bool {
	rank, ok := roleRank[caller.Role]
	if !ok {
		return false
	}
	if caller.KeyScope != scopeFull && caller.KeyScope != scopeWatch {
		return false
	}
	for _, r := range def.routes {
		if rank < roleRank[r.minRole] {
			return false
		}
		if caller.KeyScope == scopeWatch && !r.watch {
			return false
		}
	}
	if def.write && (!c.writeNamed[def.tool.Name] || rank < roleRank["member"]) {
		return false
	}
	return true
}

// writeToolsOffered returns the names of the write tools the caller is offered.
func (c *Catalog) writeToolsOffered(caller Caller) []string {
	names := []string{}
	for _, def := range c.defs {
		if def.write && c.offers(def, caller) {
			names = append(names, def.tool.Name)
		}
	}
	return names
}

// Register adds to s the tools call's caller is offered, in order, and returns them. A tool
// that is not offered is not registered, so a call of it gets the SDK's unknown-tool answer
// and makes no API request. It also adds writeInputGuard to s.
func (c *Catalog) Register(s *mcp.Server, call Call) []*mcp.Tool {
	var added []*mcp.Tool
	for _, def := range c.defs {
		if !c.offers(def, call.Caller) {
			continue
		}
		def.add(c, s, def.tool, call)
		added = append(added, def.tool)
	}
	s.AddReceivingMiddleware(c.writeInputGuard(call))
	return added
}

// isWriteTool reports whether name is a write tool of the catalog.
func (c *Catalog) isWriteTool(name string) bool {
	return slices.ContainsFunc(c.defs, func(def toolDef) bool { return def.write && def.tool.Name == name })
}

// guardsArguments reports whether writeInputGuard replaces name's refused arguments: every
// write tool's, and those of the read tools marked guardArguments.
func (c *Catalog) guardsArguments(name string) bool {
	return slices.ContainsFunc(c.defs, func(def toolDef) bool { return (def.write || def.guardArguments) && def.tool.Name == name })
}

// argumentsRefused is the result of a guarded tool call whose arguments the SDK refused
// before the tool's handler ran.
var argumentsRefused = errorBody{Kind: kindInvalidInput, Message: "The tool refused its arguments before sending any request: " +
	"they do not match its input schema. Nothing was changed. The arguments are not repeated here."}

// writeInputGuard replaces, for a tool guardsArguments names, an error result the SDK made
// itself (its input schema or argument decoding refused the call, before the tool's handler
// ran) with a fixed result that does not repeat the arguments: the SDK's text holds the
// rejected value, which could be a credential pasted by mistake, and the client's redaction
// never sees it. It logs the call's line as run does. A JSON-RPC error, such as the SDK's
// answer to an unknown tool, a result the tool itself returned, and every result of the
// other read tools pass unchanged.
func (c *Catalog) writeInputGuard(call Call) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			start := time.Now()
			res, err := next(ctx, method, req)
			if err != nil || method != "tools/call" {
				return res, err
			}
			result, ok := res.(*mcp.CallToolResult)
			if !ok || result == nil || result.GetError() == nil {
				return res, err
			}
			params, ok := req.GetParams().(*mcp.CallToolParamsRaw)
			if !ok || !c.guardsArguments(params.Name) {
				return res, err
			}
			refused, out := errorOutcome(argumentsRefused)
			c.logCall(ctx, params.Name, call, out, start)
			return refused, nil
		}
	}
}

// run executes one tool call: one wrapper Execution under one context bounded by the call's
// timeout and cancelled when the outer request ends, then one log line. body returns the
// result and the outcome the log line names.
//
// A body reports a success with outcomeOK and a result that is not an error result; anything
// else it returns is an error result with its outcome, which may carry a partial answer. When
// the call's context has ended (cancelled, or past its deadline by the clock), or the outer
// request has ended, by the time body returns, a success is late: it is replaced by the deadline or cancellation error result, and
// the log line names that outcome. An error result is kept as body returned it.
func (c *Catalog) run(ctx context.Context, name string, call Call, body func(ctx context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome)) *mcp.CallToolResult {
	start := time.Now()
	ctx, done := c.callContext(ctx, call)
	defer done()
	var res *mcp.CallToolResult
	var out outcome
	if ctx.Err() != nil {
		res, out = errorOutcome(describeError(ctx, ctx.Err()))
	} else {
		res, out = body(ctx, apiclient.NewExecution(ctx, apiclient.MCPPolicy()))
		if out.kind == outcomeOK.kind && !res.IsError {
			if err := c.callEnded(ctx, call); err != nil {
				res, out = errorOutcome(describeError(ctx, err))
			}
		}
	}
	c.logCall(ctx, name, call, out, start)
	return res
}

// callContext returns the context of one tool call: bounded by the call's timeout, and
// cancelled when the outer request ends. done releases it.
func (c *Catalog) callContext(ctx context.Context, call Call) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(ctx, c.callTimeout)
	if call.Disconnect == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(call.Disconnect, cancel)
	if call.Disconnect.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

// logCall writes the one access-log line of a tool call that started at start.
func (c *Catalog) logCall(ctx context.Context, name string, call Call, out outcome, start time.Time) {
	attrs := []slog.Attr{
		slog.String("tool", name),
		slog.String("key_id", call.KeyID),
		slog.String("request_id", call.RequestID),
		slog.String("outcome", out.kind),
		slog.Int64("duration_ms", time.Since(start).Milliseconds()),
	}
	if out.status != 0 {
		attrs = append(attrs, slog.Int("status", out.status))
	}
	if out.problemType != "" {
		attrs = append(attrs, slog.String("problem_type", out.problemType))
	}
	c.logger.LogAttrs(context.WithoutCancel(ctx), slog.LevelInfo, "mcp tool call", attrs...)
}

// ended returns why ctx has ended: its error, or context.DeadlineExceeded once the clock has
// reached its deadline, which can be before its timer publishes the error.
func (c *Catalog) ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok && !c.now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}

// callEnded returns why the call has ended: ended(ctx), or context.Canceled once the outer
// request has ended. context.AfterFunc carries that end into ctx only asynchronously, so it is
// read here directly, as run reads it at entry.
func (c *Catalog) callEnded(ctx context.Context, call Call) error {
	if err := c.ended(ctx); err != nil {
		return err
	}
	if call.Disconnect != nil && call.Disconnect.Err() != nil {
		return context.Canceled
	}
	return nil
}

// describeCallError describes the error that ended a tool call. Once the clock has reached the
// call's deadline the call is deadline_exceeded, also when its context's timer has not yet
// published that, as when the in-process transport refuses a response by its own clock and the
// client reports a transport failure. It is for the outcome of the whole call: a cause a tool
// records for part of its answer is described by describeError, by its own kind.
func (c *Catalog) describeCallError(ctx context.Context, err error) errorBody {
	if ended := c.ended(ctx); ended != nil {
		return describeError(ctx, ended)
	}
	return describeError(ctx, err)
}

// outcome is what the log line says of a tool call: ok, or an error kind with the API's
// status and problem type when there was one. It holds no text the API or a caller wrote.
type outcome struct {
	kind        string
	status      int
	problemType string
}

var outcomeOK = outcome{kind: "ok"}
