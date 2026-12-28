You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "stdio", the delivery plan's last buildable row: `cvert mcp`, which serves the MCP tool catalog over standard input and output from the `cvert` binary, calling the REST API with the key from the environment. Agent hosts that cannot send an HTTP header, or that run against a server with the HTTP endpoint turned off, use it.

The defects this slice must not have:
- a tool offered that the key could not call when its identity was established;
- a credential written to stdout, stderr or a log;
- a non-MCP byte on stdout;
- two API requests in flight at once from one process;
- a write reported as done that may not have happened, or one reported as not sent that may have been;
- a process that hangs, or one that exits where the design says it should keep serving.

Doing it right matters more than doing it fast.

**Two pull requests, in order.** Part A (shared MCP machinery in `internal/mcpserver`, no CLI change) lands first; part B (the stdio command) starts from `dev` after part A merges. The orchestrator reviews and lands each; it tells you when to start part B.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy".
- NEVER run the full suite (`go test ./...`), and never `cmd/cvert` whole: it has a database test.
- Never run a whole test file unless every test in it is one you added or changed.
- You may run `internal/mcpserver` whole ONCE per pull request, after your last change to it. It is database-free.
- Run everything else by exact name: `go test -count=1 -run '^(TestA|TestB)$' ./cmd/cvert/`.
- The one database test is part B's real-server subtest: `go test -count=1 -run '^TestCommandsAgainstARealServer$/^stdio$' ./cmd/cvert/`. Run it ONE invocation red and ONE green.
- For each new test: one failing run that shows it fails for the right reason, then one passing run. Never rerun with nothing changed.
- Capture output with `2>&1 | tee <a file in your private scratch folder>` and read the log rather than rerunning.
- If Docker answers `500` or hangs, stop and report.
- Change nothing under `internal/testutil`. Never swap the default logger by hand.
- Run `golangci-lint` with `--allow-parallel-runners`.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md`. Follow both; on test runs the rules file wins, with the exceptions above.
2. Authority, in this order; where two differ, the earlier wins and you report the difference:
   - the code as built;
   - `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`: sections 7.9 (`cvert mcp`), 7.8 (the one-request lane, deadlines, charging), 7.4 (tool list from role and scope, `--enable-write-tool`), 5.1 and 5.6 (the network client, `CVERT_WEB_URL`, version skew), and 9.4 (stdio tests);
   - `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` sections 4 and 5.

   This brief settles what those leave open; where it does, it wins, and requirement B8 corrects the design to match.
3. First commands, per part: `git status`, `git fetch origin dev`, then `git switch -c feat/mcp-shared-execution origin/dev` (part A) or `git switch -c feat/cli-mcp-stdio origin/dev` (part B). Copy `web/dist` from `C:\Users\Sam\Code\CVErt-Ops\web\dist` if it is missing (git-ignored). Run git commands one at a time.
4. Test-driven order is required (CLAUDE.md, "Test Driven Development"): for each behaviour, write the failing test, run it and see it fail for the right reason, then write only enough code to pass. Record each red run in your report.
5. The MCP Go SDK is `github.com/modelcontextprotocol/go-sdk` v1.9.1. Read its source in the module cache; the files cited below are in it.

## What exists already

If a name below is not what you find, the code wins: report it and carry on.

- **CLI configuration** (`cmd/cvert`):
  - `newInvocation`.
  - `loadKey`: exactly one of `CVERT_API_KEY_FILE` and `CVERT_API_KEY`, validated. It trims only file content.
  - `clientConfig()`.
  - `apiclient.New`, the network client: path prefixes kept, `/api/v1` appended once, HTTPS except literal loopback IPs, `CVERT_CA_FILE`, a versioned user agent.
  - Do not reuse `inv.api()` or `inv.keyOrg()`: they build CLI policy, install the pacer or report terminal CLI errors.
  - `TestOnlyMainTouchesProcessState` keeps process access in `main.go`. It searches source text, comments included.
- **The CLI's output model.** `run` buffers stdout and stderr until the command ends, and `flush` applies the secrecy check then. That cannot serve a long-lived stream.
- **The catalog** (`internal/mcpserver`):
  - `NewCatalog(Deployment{...})` refuses unknown or read-tool names in the write list. It quotes a refused name.
  - `Catalog.Register` registers the tools a `Caller` may use and adds the argument guard as receiving middleware (`c.writeInputGuard(call)`).
  - `Catalog.run` and `runWrite` build a fresh `MCPPolicy()` per call. `runWrite` installs a `dispatchRecorder` as `OrgPacer`.
  - `callContext` starts the 50-second call deadline and links `Call.Disconnect`.
  - `logCall` logs fixed fields, including `Call.RequestID`.
  - Results keep the 48,000-unit compact budget and the 4,000-unit error budget.
- **The wrapper's hook.** `Policy.BeforeAttempt` (`internal/apiclient/execution.go`) runs before every attempt, retries and splits included. Its completion function runs after the response is read and closed. A refused attempt is never retried. The HTTP path leaves it nil.
- **The HTTP endpoint** (`internal/api/mcp.go`) checks strict JSON on the original bytes of every `tools/call`, and sets `SetCacheable` to private scope with zero TTL.

## Part A: shared MCP execution (`feat/mcp-shared-execution`, title `feat(mcpserver):`)

A1. **Registration separated from the guard.**
- `internal/mcpserver` gains a way to register the eligible tool definitions for a `Caller`, without adding middleware.
- It also gains a way to apply the argument guard for a known `Call` to one request handler: `c.writeInputGuard(call)(next)`.
- `Catalog.Register` stays the HTTP path's method, with unchanged observable behaviour. It uses both pieces.
- The guard gains an explicit opt-in for a check that runs before the SDK's schema execution. It checks every decoded argument of every tool (object names and escaped spellings included) against the configured key. HTTP registration does not opt in, so its behaviour is unchanged. Stdio opts in, including on the first recovered call. Today's guard calls `next` first and replaces schema errors for the write tools and the three rule tools only.
- When a pre-dispatch refusal is logged, the tool name comes from the known catalog definition, never from the requested name.

A2. **The attempt hook on `Call`.** Add an optional `BeforeAttempt apiclient.AttemptHook` to `mcpserver.Call`. `Catalog.run` and `runWrite` build their per-call policy with it; `runWrite` keeps its `dispatchRecorder` as `OrgPacer`. Nil on the HTTP path.

A3. **A per-call local correlation ID.**
- `logCall` can take a correlation ID from the call's context, set per call by the transport.
- The HTTP path keeps `Call.RequestID` as today, which is now the filtered request ID of pull request 514.
- Never take the ID from a JSON-RPC ID, from arguments or from an API response header.

A4. **Write-aware panic handling.**
- A panic inside a registered handler is recovered where it can see that handler's state. For writes, that means inside `runWrite`, where the `dispatchRecorder` lives.
- If the recorder shows the request was sent, or cannot tell, the result is `write_outcome_unknown`. If it shows nothing was sent, the result is a definitive failure.
- A panic before an offered write handler is entered never suggests a write was sent.
- Use a fixed diagnostic, and never print the panic value.
- Release every resource the handler holds on the panic path.

A5. **Tests**, database-free, by exact name in `internal/mcpserver`:
- the separated registration and guard, including a first call arriving after registration;
- both guard modes: without the opt-in, the existing HTTP behaviour; with it, a key in any argument refused before schema execution;
- the hook installed on every attempt of `run` and `runWrite`, and nil on HTTP;
- the correlation ID in `logCall`;
- the write panic cases: before dispatch, after dispatch, and in a read tool.

Then `internal/mcpserver` whole, once at the end. If `internal/api`'s call to `Catalog.Register` changes, run `TestMCPProtocol` and `TestMCPTransport` by name. Do not run `TestMCPHTTP`. Lint `./internal/mcpserver/...` once.

## Part B: `cvert mcp` (`feat/cli-mcp-stdio`, title `feat(cli):`)

B1. **The command** (`cmd/cvert/mcp.go`, wired from `main.go` minimally).
- `cvert mcp [--enable-write-tool NAME]...`, with `cobra.NoArgs` and no key flag.
- An explicitly supplied `--output` or `--max-wait` is exit 2, because neither applies. `--url` and help work as for other commands.
- Build the catalog with `NewCatalog` before any network request: the local build version, the web base, the named write tools and a dedicated logger.
- An unknown or read-tool name in `--enable-write-tool` is exit 2 with nothing sent. Use a fixed diagnostic that does not quote the name: the CLI's withholding would otherwise turn exit 2 into exit 1 if the name held the key.
- `MCP_WRITE_TOOLS` is ignored. With no `--enable-write-tool`, the server is read-only, whatever the environment holds.
- `CVERT_WEB_URL` sets the link base. Without it, use the deployment URL with a trailing `/api/v1` removed, earlier path prefixes kept, trailing slashes trimmed. `Client.BaseURL()` includes `/api/v1/` and is the wrong link base.
- The web base must be an absolute HTTP(S) URL with no userinfo, query or fragment, and must not hold the configured key. Otherwise exit 2, with a fixed diagnostic.

**Streaming.**
- Help, usage and configuration failures before serving use the existing buffered path.
- Once serving starts, pass the real stdin and stdout to the server. From then on, no command footer, summary, usage text or buffered diagnostic may reach stdout.

B2. **Startup identity.** Call `whoami` once, under its own 5-second deadline and through the lane (B4). A late success after that deadline is never published, and the same rule applies to recovery.

**A usable identity** comes from an HTTP 200 answer (the wrapper's `run` accepts any 2xx) and has:
- `principal == api_key`;
- a key and an org with valid, non-zero UUIDs;
- an org that is not suspended;
- an issued role of viewer, member or admin;
- a scope of full or watch, and a watch key's issued role is member;
- an effective role (`org.role`) of viewer, member or admin, no higher than the issued role. A watch key whose effective role is viewer is legitimate after its creator's downgrade. A stored owner key is refused, as the HTTP endpoint refuses it.

From it, `Caller.Role` is `org.role`, `Caller.KeyScope` is `api_key.scope`, and `Caller.OrgID` is `org.id`. Log the key ID from `api_key.id`.

Use a stdio-specific classifier. `exitCodeFor` maps every non-problem wrapper failure to 1 and a typed 429 to 6, which is not this table.

| Startup outcome | Action |
|---|---|
| a usable identity | register exactly the eligible tools (section 7.4), then serve |
| 401 | exit 4, with a fixed stderr diagnostic |
| 403 | exit 5. Name suspension only when a decoded problem's type is `urn:cvert:error:org_suspended` |
| a network failure, the startup deadline, a context-caused lane refusal, a 429, a 5xx, or a `TransportError` with `ResponseReceived` and status 200 whose body could not be read | serve with no tools registered, and keep the failure for a safe diagnostic |
| an oversized, or read but undecodable, 2xx; any 2xx other than 200, whether or not its body could be read; an unusable identity; an unknown role or scope; a redirect; an unexpected local lane refusal; any other unclassified failure | exit 1, with a fixed compatibility diagnostic |
| any other 4xx | exit 8 |
| shutdown cancellation | end the process; do not enter recovery |

Classify by the HTTP status even when the wrapper reports a `BodyTooLargeError`, or a transport error while reading a response: the wrapper checks size before status, so `*Problem` alone is not enough. Shutdown cancellation takes precedence over a received status. Test the classifier table-driven and database-free:

| Wrapper outcome | Expected |
|---|---|
| oversized 401 | exit 4 |
| unreadable 403 | exit 5, without claiming suspension |
| oversized 429 or 503 | keep serving |
| oversized 200 | exit 1 |
| fully read, undecodable 200 | exit 1 |
| unreadable 200 | keep serving |
| redirect | exit 1 |
| other 4xx | exit 8 |
| unreadable 201 | exit 1 |
| shutdown cancellation with a received status | end the process |

The wrapper's single transient connection retry may give `whoami` two attempts, and each goes through the lane.

B3. **Recovering an identity.** Use one long-lived `mcp.Server`, with receiving middleware installed before connecting.
- Initialization, discovery and protocol housekeeping, `subscriptions/listen` included, proceed without identity and without the gate's deadline. `subscriptions/listen` parks until cancelled, so a timeout on it would break modern list-change subscriptions. Only `tools/list` and `tools/call` trigger a lookup.
- Every request's context in the receiving middleware is linked to the server's lifetime context, `subscriptions/listen` included (without the 50-second tool deadline), and checks cancellation on entry. The SDK's `ServerSession.Close` cancels only the subscription IDs it has seen, so a subscription accepted but not yet registered during shutdown would otherwise park for ever.
- Lookups are serialized with a cancellable wait, linked to the server's lifetime context. After acquiring the right to look up, check cancellation again, then check whether identity is now established. Do not put a permanent `sync.Once` around a lookup that can fail.
- On failure, publish nothing.
  - `tools/call` gets the ordinary bounded tool error for the lookup failure: status, problem type and retry information.
  - `tools/list` gets a JSON-RPC error with fixed, bounded text. A successful empty list would mean "no tools", which is not what is true, and the SDK's `ListToolsResult` has no error flag.
- On success:
  - Register every eligible tool, with the gate closed until the whole registration loop finishes. `AddTool` installs tools one at a time and the SDK has no atomic publication, so a failure or recovered panic during registration sets a permanent failed state while the gate is still held, before any waiter is released; then cancel the server lifetime (exit 1). Every waiting or later `tools/list` and `tools/call` refuses without entering an SDK tool handler and without another registration attempt.
  - Then publish the identity, release the gate, and continue the same request: through `c.writeInputGuard(call)(next)` with the recovered identity, so the first recovered call is guarded too.
  - Never hold the gate through a tool call; that would serialize whole calls and their retry sleeps.
  - Release the lookup right and every lane permit on panic paths.
- A later lookup that gets 401 or 403 after a startup outage reports that refusal and keeps the process alive. The exit 4 and 5 rule is for startup only.
- **The identity is a snapshot taken when it was established.** The offered tools do not follow later authorization changes. Write this into the docs:

  > REST rechecks key authentication, expiry and revocation, org suspension, and scope on every tool request. Org routes also check current membership and effective role. The global CVE routes have no membership or role check. `whoami` checks membership itself. Restart the process to rebuild the offered tool set after an authorization change.

  The `whoami` tool still calls REST each time, so a recovering `whoami` call may spend two tokens: keep the tool description's one-request statement as the cost of the tool body, and explain the extra recovery lookup in the stdio host documentation. Describe `write_tools_offered` as the process's offered set.

**Tool-list changes.**
- Set `Capabilities.Tools.ListChanged = true` explicitly, even with no tools.
- Set `SetCacheable` to private scope with zero TTL, as the HTTP endpoint does.
- The SDK's `AddTool` already sends `notifications/tools/list_changed`, debounced; send nothing yourself.
- Legacy sessions get it automatically. 2026-07-28 sessions get it through `subscriptions/listen`, which stdio must allow.
- A host that never asks again after an outage cannot be promised recovery. There is no background polling.

B4. **The one-request lane** (section 7.8), in `internal/mcpserver/stdio.go` (or a file beside it).
- There is one lane per process. It is installed as the `Call.BeforeAttempt` of part A, and the startup and recovery `whoami` lookups go through it too.
- The lane is a FIFO of waiting attempts, with explicit removal on cancellation and a handoff that releases once. A waiter checks cancellation again when it wins.
- A cancelled waiter neither sends a request nor strands the next waiter.
- FIFO means the order attempts enter the lane. The SDK dispatches calls asynchronously before middleware, so wire order is not promised.
- The lane is released between retries, during busy-slot waits, between check splits and between continuation requests.
- `/cves` attempts use the lane too, though they spend no org token. There is no CLI pacer.

**Deadlines and cancellation.**
- Keep the 50-second call deadline, the 40-second busy budget, an immediate return on 429, busy retries on `check` and dry-run, and no time-limit splitting.
- Start the 50 seconds before recovery, for `tools/call` and `tools/list` only. The receiving middleware gives the request a bounded context, and `callContext` inherits its earlier deadline.
- The SDK does not pass cancellation of `Server.Run`'s context into handler contexts: `Run` closes the session and waits for the handlers. Set the registered `Call.Disconnect` to the stdio server's lifetime context, and link recovery lookups and lane waiters to it as well.

B5. **Strict input, before the SDK's `mcp.IOTransport`.** `IOTransport` is the same implementation as `StdioTransport`, which hard-codes the process streams. The outer frame reader is authoritative:
- Read one line. Accept LF or CRLF.
- Read incrementally with bounded memory: discard leading JSON whitespace, retain at most the 1 MiB object budget plus bounded parsing state, and check trailing whitespace up to the line end without keeping it. Never read a whole line into memory and trim it afterwards; never refuse a valid object of exactly 1 MiB because of surrounding whitespace.
- Validate the complete frame before exposing any of it to the SDK:
  - only surrounding JSON whitespace is removed;
  - `jsontext.Value.IsValid()` on those bytes;
  - exactly one JSON object;
  - at most 1 MiB of object bytes, with framing counted separately;
  - no batch, no duplicate name at any depth, no invalid UTF-8, no unpaired surrogate.
- Before forwarding an object, call the pinned SDK's public `jsonrpc.DecodeMessage` on its unchanged bytes (it delegates to the decoder the IO transport uses; `internal/api/mcp.go` already calls it). If decoding fails, record a fixed input failure and signal output shutdown through the same independent path as a malformed frame, without waiting for `Server.Run`. Discard the decoded value and forward the original bytes on success. Do not validate tool arguments here. (A valid object such as `{}` that is not a JSON-RPC message otherwise makes the SDK's reader fail while the outer reader waits on an open stdin, and a response blocked on stdout would never drain.)
- Pass the unchanged object bytes followed by one LF.
- Leave the SDK's own, larger frame limit as it is. Its limit counts from the previous value's end and checks the byte after a value, so passing original trailing spaces would fail there.
- A final complete object at EOF with no newline is accepted.
- A malformed or oversized frame ends the session with one fixed stderr diagnostic and exit 1, and no REST request is sent for that frame. The reader returns its own fixed error, distinct from `io.EOF`, which the SDK treats specially. Propagate the close of the underlying input where possible.
- Valid cancellation and subscription messages pass unchanged.
- A valid MCP request whose tool arguments are invalid is an ordinary refusal and keeps the session alive.
- The frame reader and the stdio middleware preserve the original argument bytes and never pass numbers through `float64`. The SDK's own schema step decodes with `UseNumber` and re-encodes, and existing tool semantics remain authoritative there.
- Do not wrap `mcp.Connection` to intercept reads: its optional session interfaces are private to the SDK.

B6. **Tool safety.**
- Reuse the tool bodies, schemas, annotations, descriptions and rendering unchanged.
- Keep the schema-error guard for the write tools and the three rule tools, and the accepted-argument credential checks.
- Before any tool-specific API request, check every decoded tool argument against the configured key, object names and escaped spellings included. `holdsKey` already walks values. This check runs inside the guard of part A, so it also covers the first recovered call.
- For writes, a lane grant is not evidence of dispatch. Keep `dispatchRecorder.Sent`, definitive refusals, the typed duplicate success, and `write_outcome_unknown` after an uncertain dispatch.
- The SDK cancels in-flight requests when the reader closes, and for protocol 2026-07-28 it may drop the response to a call the peer cancelled. A host that loses a write response must reconcile before retrying. Document this.

B7. **Logging and stdout.**
- **Logging:**
  - The catalog logs JSON through `slog` to the injected stderr, with its fixed fields.
  - Never log raw requests, arguments, credentials, headers, bodies, cancellation reasons or wrapped causes.
  - Leave the SDK's own logger at its discard default, or pass a discard logger. Do not install `LoggingTransport`.
- **Correlation ID:** each call gets a fresh local correlation ID through part A3. The wrapper keeps sending no `X-Request-Id`. Tool errors keep the REST response's ID.
- **The outbound frame guard.** The pinned IO transport writes one message and its newline per write.
  - Before forwarding a frame, check its bytes and its decoded JSON strings for the configured key.
  - On detection, return a non-EOF write error without forwarding any byte, and write a fixed stderr diagnostic.
  - The SDK ignores the returned byte count, so turn a short write with a nil error into `io.ErrShortWrite`.
  - Every failed write, the key detection included, returns a fixed non-EOF error: an underlying `io.EOF` too, which the SDK's `Wait` treats as normal termination.
  - The guarded writer records the first fatal output error itself and cancels the server lifetime, without closing the session synchronously. The SDK records a write failure only while the writing context is live and the error is not `ErrRejected`, so a failed notification write after its context ends would otherwise go unrecorded with stdin still open.
  - The recorded output failure takes precedence over clean EOF and cancellation when the exit code is decided: exit 1, one fixed diagnostic. The command's terminal error path owns that diagnostic (the writer only records), and the writer records the failure before signalling completion or cancellation, holding no lock across the SDK's shutdown.
  - Never emit a partly scrubbed frame, and never drop one silently.
  - Do not call `ServerSession.Close` synchronously from the writer, or from a handler the close would wait for.
- **A blocked stdout.** A reader that stays connected but stops reading blocks the underlying `Write`; the SDK checks cancellation only before it, and closing the session waits for that write. Give output an interruptible path:
  - **One output owner.** A single writer goroutine owns stdout. A guarded `Write` copies the frame bytes before handing them over (the `io.Writer` contract forbids keeping the caller's slice), and returns only when the owner acknowledges that the underlying write succeeded, or with the fixed error when it failed, shutdown began, or the output path already failed.
  - Completion is delivered without blocking: the owner never blocks on an acknowledgement nobody is waiting for. After a failure or shutdown no further frame is accepted. Stream cleanup is idempotent.
  - **An independent shutdown signal.** The output path stops on the server lifetime and also when input ends or fails, not only when `Server.Run` returns. With a response already blocked on stdout, EOF does not cancel it (the SDK removed it from its in-flight map before writing) and `Server.Run` waits for it, so an implementation that cancels only after `Run` returns would hang. On clean EOF with output completing normally, the exit stays 0; a response abandoned undelivered at shutdown makes the exit 1 with a fixed diagnostic. A recorded successful completion wins over a concurrent clean EOF: a response the owner already acknowledged is never reported as undelivered.
  - **The CLI path.** Once streaming begins, bypass `flush` entirely: it writes to stdout even with an empty buffer, which can meet a closed stream or wait behind the abandoned write.
  - **Limits.** Closing an inherited blocking descriptor does not interrupt an outstanding write everywhere (Go's Unix poller does not wait on blocking descriptors). The guarantee is that `cvert mcp` decides and exits within a bound; an abandoned write may still complete if the reader resumes before the process ends. State both limits in the docs beside the SIGPIPE one.
- **Panics:** recover panics in the receiving middleware's goroutine with fixed diagnostics, and without printing the value. Part A4 covers panics inside handlers.
- **Exit and shutdown:**
  - A clean EOF exits 0. A transport failure returned to Go exits 1, with a fixed diagnostic.
  - A broken stdout, or cancellation, must not leave the command waiting for stdin.
  - On Unix, a write to a broken stdout pipe can end the process by SIGPIPE before `cvert` reports exit 1. The guarantee covers errors returned to Go; state that limit in the docs.

B8. **Documentation and design corrections.**
- `docs/client.md`: `cvert mcp`, its configuration, host setup, the exit codes, tool-list recovery and notifications, the identity snapshot (with the B3 text), the lane, uncertain writes, the SIGPIPE limit.
- `docs/agents.md`: only where stdio differs from HTTP.
- `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`:
  - lane order is entry order, not wire order;
  - a failed `tools/list` is a JSON-RPC error;
  - the 5-second startup deadline;
  - the identity snapshot and what REST still checks;
  - `list_changed` delivery per protocol version;
  - cancellation and lost write responses;
  - the malformed-frame policy.

B9. **Tests.** Write deterministic unit tests where the code lives. Drive the command end to end through two pipes and an SDK client, against `newAPIServer`, `whoamiBody`, `testKey` and `assertNoKey` (`cmd/cvert/main_test.go`); `runWith` collects output only after the command returns, so it cannot drive a session. Use channels for ordering, and test-controlled deadlines or `testing/synctest` for the lane. Use no wall-clock sleeps, and no real TCP inside a synctest bubble.

- **`internal/mcpserver`**, by name:
  - the lane's FIFO entry, cancellation handoff and panic release;
  - the identity gate's single publication;
  - failed registration after at least one tool was added, with another list and a direct call waiting: no partial list, no tool execution, one registration attempt, exit 1.
- **`cmd/cvert`**, by name:
  - `TestMCPStartup`:
    - configuration failures and unknown write names send nothing, with fixed diagnostics;
    - 401, and 403 with and without the suspension type;
    - unreachable, timeout, 429, 5xx and a 2xx whose body failed to read keep serving;
    - an unusable or non-200 identity fails closed;
    - a late identity after the deadline is not published.
  - `TestMCPIdentityRecovery`:
    - no guessed tools;
    - a failed list (JSON-RPC error) and a failed call each retry the lookup;
    - the first successful call works at once, and the first recovered call is guarded;
    - concurrent recovery publishes once;
    - eligibility, and the private cache setting;
    - a later 401 keeps the process alive.
  - `TestMCPToolListChanged`:
    - the legacy notification;
    - the 2026-07-28 notification. The SDK client subscribes asynchronously and its acknowledgement handler does nothing, so register client receiving middleware to observe `notifications/subscriptions/acknowledged` before inducing recovery.
    - Do not assert exactly one notification, or its order relative to the recovering response.
  - `TestMCPRequestLane`:
    - actual REST serialization;
    - a queued cancellation with zero sends;
    - an in-flight cancellation;
    - process cancellation while a REST request is blocked and stdin is still open;
    - the lifetime link of a subscription, tested directly on the middleware with a live incoming context independent of the server lifetime: an already-cancelled lifetime at entry, and cancellation after the wrapped subscription handler starts waiting. (Delaying a subscription inside middleware would not test the link: the SDK records the subscription's ID before running middleware, so its own close would cancel it.) Keep one end-to-end shutdown case with an open subscription as a separate integration check;
    - release during busy waits, and retries re-entering behind waiting work.
  - `TestMCPStdioFrames`:
    - two consecutive maximum-size objects;
    - CRLF;
    - trailing spaces;
    - split reads;
    - an oversized frame with a valid-looking prefix;
    - whitespace padding crossing the bound on both sides of a 1 MiB object (accepted) and of a larger one (refused), with memory bounded;
    - a final object without a newline at EOF;
    - malformed input ends the session with exit 1;
    - an escaped key;
    - stdout holds only complete JSON-RPC frames, and stderr is free of the key;
    - distinct correlation IDs;
    - the outbound guard stops the stream, with stdin left open, for: a key in a frame, a writer returning `io.EOF`, a short writer, and a failed write whose context has ended; each gives termination, exit 1 and one fixed diagnostic;
    - a stdout `io.Pipe` whose reader stays open without draining, with a signal that the underlying write has entered: after process cancellation, after stdin closes, after a malformed next frame, and after a next frame of `{}` (valid JSON that is not a JSON-RPC message), the last three without external cancellation and with stdin left open where it applies, the command ends within a bound, exit 1, and the writer goroutine is joined. Use a deadline only as the failure bound, never a timing sleep;
    - a successful acknowledgement made available, then EOF signalled before the waiting caller consumes it, then the caller released: exit 0, exactly one complete frame, no failure diagnostic;
    - the output owner's contract: copied bytes (the caller's slice reused after `Write` returns does not change what is written), no submission after failure, idempotent cleanup.
  - `TestMCPStdioWrites`:
    - a named member write;
    - an unoffered write refused, with no write request;
    - cancellation before dispatch;
    - an uncertain outcome after dispatch;
    - a definitive refusal;
    - the typed duplicate;
    - a first recovered write refused before dispatch.
  - `TestMCPStdioProcess`:
    - build the command once from the package directory into `t.TempDir`, with the platform's executable suffix;
    - run it against a scripted loopback API, under a bounded child-process context;
    - drain stderr concurrently, complete one exchange before closing stdin, and wait for exit;
    - assert no cold-build duration.
  - Existing tests, once each by name (this run also satisfies B10's `TestCLILinksNoServerPackage`): `TestOnlyMainTouchesProcessState`, `TestCLILinksNoServerPackage`, `TestConfigurationErrorsExitTwoAndSendNothing`, `TestKeyFileContentIsTrimmedAndURLFlagIsUsed`, `TestNoFlagNameContainsKey`, `TestMalformedKeyEchoedByAUsageErrorIsWithheld`, `TestKeyInJSONEscapedFormIsWithheld`.
- **`internal/mcpserver`** whole, once, at the end.
- **Real server:** one subtest, `stdio`, under `TestCommandsAgainstARealServer`.
  - Setup: a fresh org from `f.newKey(t)` (member, full scope), `--enable-write-tool add_watchlist_item`, and a watchlist created through the store.
  - Cost: six org tokens under the frozen limiter clock.

  | Step | Org tokens |
  |---|---|
  | startup `whoami` | 1 |
  | discovery, the tool list, and an unoffered `remove_watchlist_item` called by name | 0 |
  | the `whoami` tool | 1 |
  | `get_advisory` for `drupalCVE` (a `/cves` route) | 0 |
  | `list_watchlists` | 1 |
  | `add_watchlist_item` | 1 |
  | the same add again (the typed duplicate) | 1 |
  | `list_watchlist_items`, showing one item | 1 |

B10. **Guards and lint, once at the end.**
- `openapi.json` and `go.mod` unchanged; the SDK is already a dependency.
- `TestCLILinksNoServerPackage`: covered by its B9 run; do not run it again. `TestDependencyBoundary` is covered by the whole `internal/mcpserver` run.
- `golangci-lint run --allow-parallel-runners ./cmd/cvert/... ./internal/mcpserver/...`: 0 issues.

## Report, after each part

- the pull request number, into `dev`, with its body ending with the line `🤖 Generated with [Claude Code](https://claude.com/claude-code)`;
- the head and the test files changed;
- exactly what you ran, with results: red and green per test;
- where the brief was wrong against the code;
- for part B, what an agent-host user needs that the docs do not say.

Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Not in this slice

- a stdio bridge to the HTTP endpoint;
- background identity polling;
- deliberate SIGPIPE handling;
- any REST route, `openapi.json`, generated-client or wrapper change: report a wrapper defect instead;
- the real-host checks with Claude Code and Codex;
- `MCP_ENABLED`'s default.
