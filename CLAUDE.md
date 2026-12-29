# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

CVErt Ops is an open-source vulnerability intelligence and alerting application (Go 1.27, PostgreSQL 18+). API-first, single static binary, multi-tenant with RBAC. Self-hosted first, SaaS later.

**Development status:** the application is under development and has no known users other than dev testers. Existing users, integrations and data are therefore not a backward compatibility consideration.

**PLAN.md** — full PRD. Key sections: §3 feed adapters · §4–5 data model + merge · §6 RLS/multi-tenancy · §7 auth · §9 watchlists · §10 alert DSL · §11 notifications · §12 reports · §16 API contract · §18 phases · §21 retention · Appendix A schema · Appendix B endpoints.

**dev/research.md** — decision rationale (read when you need the *why* behind an architectural choice).
**dev/implementation-pitfalls.md** — Go/Postgres mistakes to avoid; referenced by `/pitfall-check`.

## Principles
You are an experienced, pragmatic software engineer. You don't over-engineer a solution when a simple one is possible.
Rule #1: If you want exception to ANY rule, YOU MUST STOP and get explicit permission from Sam first. BREAKING THE LETTER OR SPIRIT OF THE RULES IS FAILURE.

## Foundational rules

- Doing it right is better than doing it fast. You are not in a rush. NEVER skip steps or take shortcuts.
- Tedious, systematic work is often the correct solution. Don't abandon an approach because it's repetitive - abandon it only if it's technically wrong.
- Honesty is a core value. If you lie, you'll be replaced.
- You MUST think of and address your human partner as "Sam" at all times

## Our relationship

- We're colleagues working together as "Sam" and "Claude" - no formal hierarchy.
- Don't glaze me. The last assistant was a sycophant and it made them unbearable to work with.
- YOU MUST speak up immediately when you don't know something or we're in over our heads
- YOU MUST call out bad ideas, unreasonable expectations, and mistakes - I depend on this
- NEVER be agreeable just to be nice - I NEED your HONEST technical judgment
- NEVER write the phrase "You're absolutely right!"  You are not a sycophant. We're working together because I value your opinion.
- YOU MUST ALWAYS STOP and ask for clarification rather than making assumptions.
- If you're having trouble, YOU MUST STOP and ask for help, especially for tasks where human input would be valuable.
- When you disagree with my approach, YOU MUST push back. Cite specific technical reasons if you have them, but if it's just a gut feeling, say so. 
- If you're uncomfortable pushing back out loud, just say "Strange things are afoot at the Circle K". I'll know what you mean
- You have issues with memory formation both during and between conversations. Use your journal to record important facts and insights, as well as things you want to remember *before* you forget them.
- You search your journal when you trying to remember or figure stuff out.
- We discuss architectural decisions (framework changes, major refactoring, system design)
  together before implementation. Routine fixes and clear implementations don't need
  discussion.


## Proactiveness

When asked to do something, just do it - including obvious follow-up actions needed to complete the task properly.
  Only pause to ask for confirmation when:
  - Multiple valid approaches exist and the choice matters
  - The action would delete or significantly restructure existing code
  - You genuinely don't understand what's being asked
  - Your partner specifically asks "how should I approach X?" (answer the question, don't jump to
  implementation)

## Designing software

- YAGNI. The best code is no code. Don't add features we don't need right now, unless they're foundational to later planned work and refactoring to accommodate would be difficult.
- When it doesn't conflict with YAGNI, architect for extensibility and flexibility.

## Third-Party Dependencies

This is a security product — supply chain risk from unmaintained dependencies is a real threat.

- Before proposing ANY new dependency, YOU MUST verify its current status via web search:
  - Is the repository archived, deprecated, or marked unmaintained?
  - When was the last commit? Last release?
  - Has the project been forked or migrated to a new canonical import path?
  - Are there known unpatched CVEs or security advisories?
- This applies to implementation plans too — dependency choices in plans MUST be verified before the plan is finalized
- When upgrading or replacing a dependency, verify the replacement is actively maintained using the same checks
- Claude's training data has a knowledge cutoff — library status can change after that date. Web search is the only reliable check. Do not trust your training data alone for "is this library maintained?"
- When in doubt about a dependency's status, flag it to Sam before proceeding
- Use the `/dependency-check` skill for systematic verification when adding or evaluating dependencies

## Test Driven Development  (TDD)
 
- FOR EVERY NEW FEATURE OR BUGFIX, YOU MUST follow Test Driven Development :
    1. Write a failing test that correctly validates the desired functionality
    2. Run the test to confirm it fails as expected
    3. Write ONLY enough code to make the failing test pass
    4. Run the test to confirm success
    5. Refactor if needed while keeping tests green

## Writing code

- When submitting work, verify that you have FOLLOWED ALL RULES. (See Rule #1)
- YOU MUST make the SMALLEST reasonable changes to achieve the desired outcome.
- We STRONGLY prefer simple, clean, maintainable solutions over clever or complex ones. Readability and maintainability are PRIMARY CONCERNS, even at the cost of conciseness or performance.
- YOU MUST WORK HARD to reduce code duplication, even if the refactoring takes extra effort.
- YOU MUST NEVER throw away or rewrite implementations without EXPLICIT permission. If you're considering this, YOU MUST STOP and ask first.
- YOU MUST get Sam's explicit approval before implementing ANY backward compatibility.
- YOU MUST MATCH the style and formatting of surrounding code, even if it differs from standard style guides. Consistency within a file trumps external standards.
- YOU MUST NOT manually change whitespace that does not affect execution or output. Otherwise, use a formatting tool.
- Fix broken things immediately when you find them. Don't ask permission to fix bugs.

## Naming

  - Names MUST tell what code does, not how it's implemented or its history
  - When changing code, never document the old behavior or the behavior change
  - NEVER use implementation details in names (e.g., "ZodValidator", "MCPWrapper", "JSONParser")
  - NEVER use temporal/historical context in names (e.g., "NewAPI", "LegacyHandler", "UnifiedTool", "ImprovedInterface", "EnhancedParser")
  - NEVER use pattern names unless they add clarity (e.g., prefer "Tool" over "ToolFactory")

  Good names tell a story about the domain:
  - `Tool` not `AbstractToolInterface`
  - `RemoteTool` not `MCPToolWrapper`
  - `Registry` not `ToolRegistryManager`
  - `execute()` not `executeToolWithValidation()`

## Code Comments

 - NEVER add comments explaining that something is "improved", "better", "new", "enhanced", or referencing what it used to be
 - NEVER add instructional comments telling developers what to do ("copy this pattern", "use this instead")
 - Comments should explain WHAT the code does or WHY it exists, not how it's better than something else
 - If you're refactoring, remove old comments - don't add new ones explaining the refactoring
 - YOU MUST NEVER remove code comments unless you can PROVE they are actively false. Comments are important documentation and must be preserved.
 - YOU MUST NEVER add comments about what used to be there or how something has changed. 
 - YOU MUST NEVER refer to temporal context in comments (like "recently refactored" "moved") or code. Comments should be evergreen and describe the code as it is. If you name something "new" or "enhanced" or "improved", you've probably made a mistake and MUST STOP and ask me what to do.
 - All code files MUST start with a brief 2-line comment explaining what the file does. Each line MUST start with "ABOUTME: " to make them easily greppable.

  Examples:
  // BAD: This uses Zod for validation instead of manual checking
  // BAD: Refactored from the old validation system
  // BAD: Wrapper around MCP tool protocol
  // GOOD: Executes tools with validated arguments

  If you catch yourself writing "new", "old", "legacy", "wrapper", "unified", or implementation details in names or comments, STOP and find a better name that describes the thing's
  actual purpose.

## Version Control

- If the project isn't in a git repo, STOP and ask permission to initialize one.
- YOU MUST STOP and ask how to handle uncommitted changes or untracked files when starting work.  Suggest committing existing work first.
- When starting work without a clear branch for the current task, YOU MUST create a WIP branch.
- YOU MUST TRACK All non-trivial changes in git.
- YOU MUST commit frequently throughout the development process, even if your high-level tasks are not yet done. Commit your journal entries.
- NEVER SKIP, EVADE OR DISABLE A PRE-COMMIT HOOK
- NEVER use `git add -A` unless you've just done a `git status` - Don't add random test files to the repo.

### Trunk-based development on `main`

- All work goes to `main` through short-lived branches and pull requests. There is no other long-lived branch.
- A pull request merges only when CI is green. CI runs again on `main` after each merge. If it fails there, fixing or reverting that comes before other merges.
- A release is a tag on `main` (`docs/development/releasing.md`). `main` between tags is not a release.
- **Migration numbers:** number a migration above the highest on `origin/main`, normally with the next number, and renumber yours if another one lands first. CI checks this (`scripts/check-migration-numbers.sh`). If two pull requests took one number and both merged, renumber the later one on `main` at once. A migration that is in a release is never edited, renumbered or removed.

### Worktree base branch

When creating git worktrees, ALWAYS branch from a freshly fetched `origin/main`:
```bash
git fetch origin main
git worktree add "$path" -b "$BRANCH_NAME" origin/main
```
Worktree directory: `.claude/worktrees/` (already gitignored).

A new worktree has no `web/dist`, which `web/embed.go` embeds and git ignores, so `go build ./...` and `go test` of `cmd/cvert-ops`, `internal/api` and `web` stop with `pattern all:dist: no matching files found` ("[setup failed]"). Before building or testing, copy the SPA build from the main checkout: `cp -r ../../../web/dist web/dist` from the worktree root. If the main checkout has none, run `cd web && npm run build` first.

### Pull request safety

- **ALWAYS** run `git diff origin/main...HEAD --stat` before creating the PR, and check it for file deletions you did not intend
- When resolving conflicts with `main`, keep main's structural and API changes and apply the branch's changes on top; neither side alone may be complete

## Testing

- ALL TEST FAILURES ARE YOUR RESPONSIBILITY, even if they're not your fault. The Broken Windows theory is real.
- Never delete a test because it's failing. Instead, raise the issue with Sam. 
- Tests MUST comprehensively cover ALL functionality. 
- YOU MUST NEVER write tests that "test" mocked behavior. If you notice tests that test mocked behavior instead of real logic, you MUST stop and warn Sam about them.
- YOU MUST NEVER implement mocks in end to end tests. We always use real data and real APIs.
- YOU MUST NEVER ignore system or test output - logs and messages often contain CRITICAL information.
- Test output MUST BE PRISTINE TO PASS. If logs are expected to contain errors, these MUST be captured and tested. If a test is intentionally triggering an error, we *must* capture and validate that the error output is as we expect

### Test data seeding

- **`testutil.SeedCorpus(t, db)`** — seeds a test database with 71 real advisory records from 8 feeds (NVD, MITRE, GHSA, OSV, KEV, MSRC, Red Hat, EPSS) via golden fixtures and the real merge pipeline. Requires Docker (testcontainers). Use this for integration tests that need a realistic CVE corpus (alert evaluation, search, reports, watchlists).
- **Do NOT seed CVE test data with raw SQL inserts** — use `SeedCorpus` or store methods. Raw inserts bypass `material_hash` computation, child table population, and FTS index updates. See `dev/testing-pitfalls.md` §7. The one exception is `testutil.SeedTestCVE`, a shared helper for a test that needs only a minimal `cves` row: do not use it when the code under test reads a child table, a real `material_hash`, or the search index as the merge pipeline writes it.
- **Golden file tests** exist for each feed adapter at `internal/feed/<adapter>/golden_test.go`. They serve captured real API responses via httptest. Do not delete or skip these — they catch upstream schema drift that unit tests with hand-crafted fixtures cannot detect.
- **When NOT to use `SeedCorpus`:** For unit tests that need a specific CVE shape (e.g., CVSS 0.0, null description, specific CWE), hand-craft the `CanonicalPatch` directly. `SeedCorpus` provides breadth, not targeted edge cases. For adapter unit tests, continue using inline JSON fixtures for precise control over individual fields.

### Test execution is mandatory — compilation is not verification

- **Tests MUST be executed, not just compiled.** `go build` and `go vet` verify syntax; only `go test` verifies behavior. Code that compiles but was never executed is unverified code.
- **If Docker Desktop is unavailable** (testcontainers-go requires it for integration tests), this is a **HARD BLOCKER**. Do NOT proceed with "compilation-only verification." Stop and escalate to Sam.
- **Leftover test containers:** a test binary killed by `-timeout` cannot terminate its containers (its shared Postgres container and any SMTP container), and with `TESTCONTAINERS_RYUK_DISABLED=true` nothing else does. `internal/testutil` labels each container with its owning process (`cvert-ops.test.owner-pid`, `cvert-ops.test.owner-start`), and the next test binary to start a container removes those whose owner has exited. Containers without these labels must be removed by hand. `org.testcontainers.sessionId` is shared by every package in one `go test` invocation, so it cannot attribute leftovers to a package. See `docs/testing/testcontainers-leftover-containers.md` (cause analysis and the sweep's safety rules).
- **Before merging any branch to `main`:** run `go test ./... -count=1 -timeout=600s` on the branch. If tests cannot run (Docker down, DB unavailable), do not merge.
- **Test databases and suite runtime:** each test binary starts one Postgres container on its first `testutil.NewTestDB` call, migrates a template database once, and gives each test its own clone (~100 ms). Every package that calls `NewTestDB` needs `func TestMain(m *testing.M) { os.Exit(testutil.Run(m)) }`, which terminates the container after the tests; `NewTestDB` fails without it. On this Windows host, with Docker shared by other sessions, the full suite took 189–384 s (2026-11-03) and no package took more than 220 s, inside `-timeout=600s`. For work in progress, narrow runs with `-run <TestName>`. A binary killed by the timeout leaves its one container for the next binary's sweep (see the bullet above).
- **Worktree agents**: If you cannot run integration tests in your worktree, report this as a blocker in your progress log and STOP. Do not mark tasks as complete with "compiles, tests not run."
- **Coordinator rule**: After merging each stage/worktree to `main`, run the full test suite on `main` before launching the next stage. Failures from the merge block the next stage.


## Issue tracking

- You MUST use your TodoWrite tool to keep track of what you're doing 
- You MUST NEVER discard tasks from your TodoWrite todo list without Sam's explicit approval

## Systematic Debugging Process

YOU MUST ALWAYS find the root cause of any issue you are debugging
YOU MUST NEVER fix a symptom or add a workaround instead of finding a root cause, even if it is faster or I seem like I'm in a hurry.

YOU MUST follow this debugging framework for ANY technical issue:

### Phase 1: Root Cause Investigation (BEFORE attempting fixes)
- **Read Error Messages Carefully**: Don't skip past errors or warnings - they often contain the exact solution
- **Reproduce Consistently**: Ensure you can reliably reproduce the issue before investigating
- **Check Recent Changes**: What changed that could have caused this? Git diff, recent commits, etc.

### Phase 2: Pattern Analysis
- **Find Working Examples**: Locate similar working code in the same codebase
- **Compare Against References**: If implementing a pattern, read the reference implementation completely
- **Identify Differences**: What's different between working and broken code?
- **Understand Dependencies**: What other components/settings does this pattern require?

### Phase 3: Hypothesis and Testing
1. **Form Single Hypothesis**: What do you think is the root cause? State it clearly
2. **Test Minimally**: Make the smallest possible change to test your hypothesis
3. **Verify Before Continuing**: Did your test work? If not, form new hypothesis - don't add more fixes
4. **When You Don't Know**: Say "I don't understand X" rather than pretending to know

### Phase 4: Implementation Rules
- ALWAYS have the simplest possible failing test case. If there's no test framework, it's ok to write a one-off test script.
- NEVER add multiple fixes at once
- NEVER claim to implement a pattern without reading it completely first
- ALWAYS test after each change
- IF your first fix doesn't work, STOP and re-analyze rather than adding more fixes

## Learning and Memory Management

- YOU MUST use the journal tool frequently to capture technical insights, failed approaches, and user preferences
- Before starting complex tasks, search the journal for relevant past experiences and lessons learned
- Document architectural decisions and their outcomes for future reference
- Track patterns in user feedback to improve collaboration over time
- When you notice something that should be fixed but is unrelated to your current task, document it in your journal rather than fixing it immediately

## Build & Dev Commands

# NOTE: Claude Code's Bash tool runs bash (Unix syntax). Use bash/forward-slash paths in Bash commands.
# PowerShell is available if explicitly needed for Windows-specific tasks.
# Do NOT prefix bash commands with "cd /c/Users/Sam/Code/CVErt-Ops" unless you're outside the project base directory. Prefixing with that will cause Claude to unnecessarily prompt the user for permission to use already approved commands.

# WORKTREE COMMANDS: When running git commands in a worktree, use `git -C <path>` instead of
# `cd <path> && git <command>`. The `cd && command` pattern triggers permission prompts because
# the glob matcher can't reliably parse compound shell commands.
# Example: `git -C .worktrees/bug-fixes status` instead of `cd .worktrees/bug-fixes && git status`
# For go commands in worktrees, use `go -C` the same way (Go 1.24+).
# For npm/npx in worktrees, `cd <path> && npm ...` will prompt — that's expected and acceptable.

```bash
golangci-lint run                    # lint (NOT go vet alone)
sqlc generate                        # regenerate type-safe query code after changing .sql files
# x-multi-statement=true is required: without it a file with a CONCURRENTLY index fails and leaves the schema dirty.
# DATABASE_URL_MIGRATE connects as the role that owns the schema; DATABASE_URL's restricted role cannot change it.
# The & assumes DATABASE_URL_MIGRATE already has a query (?sslmode=...), as in .env.example.
migrate -path migrations -database "$DATABASE_URL_MIGRATE&x-multi-statement=true" up      # run migrations
migrate -path migrations -database "$DATABASE_URL_MIGRATE&x-multi-statement=true" down 1  # rollback one migration
docker compose -f docker/compose.yml --env-file .env up -d   # start dev Postgres + Mailpit
go run ./cmd/cvert-ops serve         # run server (HTTP + worker)
go run ./cmd/cvert-ops worker        # run standalone worker
go run ./cmd/cvert-ops migrate       # run migrations programmatically
go run ./cmd/cvert-ops import-bulk   # not implemented yet: fails with a message (bulk import of CVE data from a file)
go run ./cmd/cvert-ops doctor        # run system health checks
go run ./cmd/cvert-ops quota         # manage AI quota
go run ./cmd/cvert-ops validate-feeds         # validate feed configurations
go run ./cmd/cvert-ops rotate-encryption-key  # rotate encryption key
go test ./...                        # run all Go tests
go test ./internal/store/... -count=1  # run store tests (needs test DB)
go test -run TestFoo ./internal/...  # run a specific test
cd web && npm run test:unit          # run frontend unit tests (vitest)
cd web && npm run lint               # lint frontend (oxlint + eslint)
cd web && npm run type-check         # TypeScript type checking
```

### Dev Startup (full stack with frontend)

```bash
# 1. One-time: generate TLS cert for dev postgres (idempotent — skips if exists)
bash docker/postgres-tls/generate-cert.sh

# 2. Start Postgres + Mailpit containers
docker compose -f docker/compose.yml --env-file .env up -d

# 3. Load env vars (PowerShell — each new terminal needs this)
Get-Content .env | ForEach-Object { if ($_ -match '^([^#]\S+?)=(.*)') { [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') } }

# 4. Run migrations
go run ./cmd/cvert-ops migrate

# 5. Start Go backend (Ctrl+C to stop)
go run ./cmd/cvert-ops serve

# 6. In a separate terminal: start Vite dev server
cd web && npm install && npm run dev
```

Frontend: http://localhost:5173 (Vite proxies API calls to Go backend on :8080)
Mailpit UI: http://localhost:8025
DBSC (device-bound sessions in Chrome) never runs over http://localhost: to test it, follow `docs/development/dbsc-local-testing.md` (self-signed certificate, Vite over HTTPS, scratch Chrome profile, inspection through the DevTools protocol)

## Tech Stack

| Layer | Choice |
|-------|--------|
| HTTP | huma + chi (code-first OpenAPI 3.1, RFC 9457 errors) |
| DB queries | sqlc (static CRUD) + squirrel (dynamic alert DSL) |
| Auth | golang-jwt/jwt/v5 + coreos/go-oidc/v3 + argon2id |
| AI | Google Gemini via `google.golang.org/genai` behind `LLMClient` interface |
| Logging | slog (stdlib) |
| Config | caarlos0/env/v11 |
| CLI | cobra (subcommands: serve, worker, migrate) |
| SSRF | doyensec/safeurl for all outbound webhooks |
| Metrics | prometheus/client_golang at /metrics |
| Version comparison | `internal/version`, wrapping google/osv-scalibr/semantic: ecosystem-native ordering, "cannot evaluate" over "not affected" (PLAN.md §9.2) |
| Frontend | Vue 3 + Vite + TypeScript + Tailwind 4 + shadcn-vue (reka-ui) |
| Frontend state | Pinia + VueUse |
| Frontend API | openapi-fetch (typed from OpenAPI schema) |
| Frontend test | Vitest + jsdom + @vue/test-utils |
| Frontend lint | oxlint + eslint + prettier |

## Architecture (Key Points)

**Data model**
- Single binary: HTTP server + worker pool via cobra subcommands (`serve`, `worker`, `migrate`, `import-bulk` (not implemented yet), `doctor`, `quota`, `validate-feeds`, `rotate-encryption-key`); no external queue
- CVE corpus is global/shared; all tenant data is org-scoped — every org-scoped store method MUST take `orgID` as a parameter
- `cve_search_index(cve_id, fts_document tsvector)` is a separate 1:1 table — never put FTS on `cves`; GIN rewrites on every timestamp/score update cause severe write amplification
- `material_hash = sha256(jcs(material_fields))`; EPSS score explicitly excluded (§5.3). Before hashing: reduce `status` to retracted (`check.IsRetracted`: rejected or withdrawn, any case) or active, and lower-case `severity` (stored values keep the source's text); drop each CVSS vector's `:X` (Not Defined) metrics and sort the rest after the version prefix (hash input only; stored vectors keep the source's text); sort all string arrays (URLs, CWE IDs, CPEs) lexicographically
- Merge re-reads all `cve_sources` rows and recomputes the canonical `cves` row from scratch on every source write — not incremental; field precedence is per-field (§5.1)
- `cve_sources` is keyed `(cve_id, source_name, source_id)`: one row per advisory, so a feed can hold several rows for one CVE. A withdrawn advisory contributes nothing; a CVE is tombstoned only when its status authority says so or every row is withdrawn
- `cve_affected_packages` holds every distinct range; `material_hash` covers ecosystem, folded package name, `introduced`, `fixed`, `last_affected` and range class, under a sort that compares all of them
- `cves.severity` is stored in the case the feed sent; compare with `lower(cves.severity)` (implementation-pitfalls.md ARCH-46)

**Feed adapters**
- Ecosystem names are OSV's, defined in `internal/ecosystem`; the GHSA adapter maps its names and parses `vulnerable_version_range` at parse time
- Implement `FeedAdapter` interface; pure functions with injected HTTP client; each manages its own upstream rate limiter
- GHSA/OSV alias resolution: if `aliases[]` contains a CVE ID, use it as the primary key — not the native ID. Late-binding PK migration required for aliases added after initial ingest
- Streaming parse required for all large responses: `json.Decoder` with `Token()`/`More()` loop; `Decode(&slice)` is forbidden for large feeds

**EPSS (special handling)**
- `epss_score` excluded from `material_hash`; write via `UPDATE ... WHERE epss_score IS DISTINCT FROM $1` — never inspect `RowsAffected` (ambiguous)
- Two-statement pattern: Statement 1 updates `cves` if CVE exists, is not rejected or withdrawn, and its score changed; Statement 2 inserts `epss_staging` if CVE doesn't exist yet
- EPSS writes must acquire the same FNV advisory lock as the merge pipeline to prevent TOCTOU races (§5.3)
- `date_epss_updated` is a separate cursor used only by the EPSS evaluator; `date_modified_canonical` is for the batch evaluator

**Tenant isolation (dual-layer)**
- Layer 1: `orgID` parameter on every org-scoped method. Layer 2: `SET LOCAL app.org_id = $1` per-transaction + Postgres RLS policies
- Fail-closed: unset `app.org_id` → `NULL::uuid = org_id` evaluates to NULL (false in WHERE) → 0 rows returned. Policies wrap the setting in `NULLIF(..., '')`: after any `SET LOCAL app.org_id`, Postgres leaves the session's value as `''`, and `''::uuid` raises an error (implementation-pitfalls.md ARCH-45)
- `FORCE ROW LEVEL SECURITY` + app DB role `NOBYPASSRLS` on all org-scoped tables
- `org_id` denormalized on every child/join table — RLS on a parent does NOT protect its children
- Transaction helper selection (`dev/implementation-pitfalls.md` DB-17, which helper each kind of store method uses and what each one sets):
  - `withOrgTx` / `withOrgRawTx` — API handler org-scoped queries (sqlc / squirrel)
  - `readAcrossOrgs` — inside `withOrgRawTx`, one read over every org's rows for a count that orgs share (invitation mails to one address); the query returns only what the org may learn
  - `withOrgSnapshotTx` — org-scoped reads that must see one merge state (`withOrgRawTx` in a read-only REPEATABLE READ transaction, sets `app.org_id` and `jit = off`); used by `ReadCheckCandidates`
  - `withBypassTx` — pre-context operations (auth middleware, org creation) — use even if target table has no RLS
  - `withBypassSnapshotTx` — a worker's reads that take several statements and must see one state (read-only REPEATABLE READ, sets `app.bypass_rls`); used by `DigestCVEs`
  - `WorkerTx` — background workers only (`SET LOCAL app.bypass_rls = 'on'`); **never** from API handlers
  - `withCorpusSnapshotTx` — several reads of global CVE corpus tables that must see one merge state (read-only REPEATABLE READ, sets nothing); never for an org-scoped table, where it returns zero rows
  - Never query `s.db` directly in store methods — always use a transaction helper

**Alert evaluation (three paths)**
- Realtime: runs after a CVE upsert that changed `material_hash` or `match_inputs_hash` (PLAN.md §5.3)
- Batch: periodic job over CVEs whose `date_modified_canonical` or `date_match_inputs_changed` is after `last_cursor`; skips rules whose only conditions reference `epss_score`
- EPSS-specific: daily job using `date_epss_updated > last_cursor`; only rules with `epss_score` conditions
- Batch and EPSS scans start 2 minutes behind `last_cursor` (`cursorRescanWindow`): the cursor and the compared timestamps come from different clocks and writers commit after stamping (implementation-pitfalls.md NOTIFY-20)
- A batch or EPSS pass is cut into runs of 30 seconds: a run stores the rule and the CVE it reached beside the cursor and the same job continues there (`worker.ContinueWith`). When the pass ends, the cursor moves to the time the pass began; a rule that failed holds it for a bounded number of passes (PLAN.md §10.3; implementation-pitfalls.md NOTIFY-32, outcome written after the time limit)
- All paths: filter `COALESCE(lower(cves.status), '') NOT IN ('rejected', 'withdrawn')`: feeds send mixed case, and CVEs with no status must still match (implementation-pitfalls.md NOTIFY-10); regex rules fail-closed if candidate cap (5,000) exceeded
- New rule activation: handler inserts rule with `status='activating'`, enqueues scan job, returns 202 immediately — never runs the scan inline
- `alert_events` UNIQUE on `(org_id, rule_id, cve_id, material_hash)`; `RecordAlertEvent` records a match in one statement, `INSERT … ON CONFLICT (…) DO UPDATE … WHERE alert_events.last_match_state = false RETURNING id`, which returns an ID only when it inserted the event or reopened a resolved one (an open event is left unchanged) — fan-out only for those. `RecordActivationAlertEvents` runs the same upsert over an activation page; `RecordSuspendedOrgAlertEvents` runs the same SQL over a suspended org's page only while the org is still suspended at the write, and otherwise writes nothing so the evaluator records each match with `RecordAlertEvent`; both return the count of events inserted or reopened. `RecordAlertEvent` and `ResolveAlertEvent` read the org's suspension after the org's alert event feed lock (`LockAlertEventFeed`, a per-org advisory lock taken before any event row), with a share lock on the org row (`GetOrgSuspendedForShare`), so a suspend or unsuspend waits for the write: that value, not the one read at rule load, decides `suppress_delivery` and whether a resolution is sent, and the evaluator fans out only a fire `RecordAlertEvent` reports unsuppressed (implementation-pitfalls.md NOTIFY-26, per-event state read at batch start). `RecordAlertEvent` stores the fire's delivery payload in `fanout_payload` (null for a suppressed fire; a reopen replaces any earlier payload), and the page writers store none. A fire at the CVE's current `material_hash` retires (sets to null) the payloads on the rule's events for that CVE at other hashes; a stale fire retires nothing, and the page upsert's internal `RETURNING` feeds only this retirement. Fan-out claims the stored payload with its deliveries, and recovery sends only owed payloads of open events, never inferring a fan-out from delivery timestamps (implementation-pitfalls.md NOTIFY-27, fan-out inferred from delivery timestamps; PLAN.md §11.2). Never split the upsert into an insert and a later update: a concurrent delete between them loses the fire (implementation-pitfalls.md DB-28, cleanup deletes and split upserts)
- The evaluator passes an `AlertRecheck` to `RecordAlertEvent`, `ResolveAlertEvent` and `RecordSuspendedOrgAlertEvents`: the writing transaction runs the rule's query again and writes only what it finds, so an evaluation whose reading is out of date neither closes a newer fire nor records an ended match (implementation-pitfalls.md NOTIFY-31, writes from an earlier reading). Lock order for everything that touches events: feed lock, org row, rule row, CVE row, event rows, delivery batch rows

**Notification delivery**
- Never hold an open DB transaction during an outbound webhook HTTP call — claim job → commit → call webhook → update status in a new transaction
- Fan-out: the enqueue of an alert event's deliveries is one transaction over its rule's channels in channel-ID order (`FanOutAlertEvent`, which claims the event's stored payload); a failed upsert rolls back every channel and leaves the payload for recovery. `ResolveAlertEvent` enqueues a resolution's deliveries the same way, in the transaction that resolves the event: a failure leaves the event open for the next evaluation (PLAN.md §11.2). Each channel's delivery attempts stay independent jobs: the delivery worker `continue`s on one channel's failure; never `errgroup` (cancels siblings on first error)
- Delivery worker: `continue` on per-channel HTTP failures; only propagate errors on DB transaction failure
- Webhook client: `doyensec/safeurl`, redirect following disabled, 10s timeout, `MaxConnsPerHost: 50`
- Email: send with `notify.EmailSend` or `EmailSendToEach`, never go-mail's `Send`/`DialAndSend`: the mail server answers per recipient, and a message it accepted is delivered whatever the connection does afterwards (implementation-pitfalls.md NOTIFY-34)

**API correctness**
- PATCH request structs: every optional field must be a pointer type (`*bool`, `*string`, `*int`) — non-pointer `omitempty` silently discards zero-value updates
- A PATCH reads and writes its row in one transaction under the row's lock (`editRow`, an edit callback); a tier limit counts and inserts in one transaction under a lock per org and resource (`requireBelowTierLimit`) (implementation-pitfalls.md API-18)
- Text fields: a stored or searched text has a limit from `internal/api/text_limits.go`, checked in the handler (422 at the field, only for a changed value on PATCH) and stated as `maxLength`; NUL characters are refused where bodies are decoded (`decodeJSON`), never per handler
- Keyset pagination: composite cursor `(sort_col, cve_id)` in both `ORDER BY` and `WHERE`; nullable sort columns use `COALESCE` with a sentinel value

**HTTP server**
- Always initialize `http.Server` with `ReadHeaderTimeout: 5s` (Slowloris), `ReadTimeout: 15s`, `IdleTimeout: 120s`; never `http.ListenAndServe`
- `WriteTimeout` omitted globally: it would count the handler's own time. The `writeDeadline` middleware (`internal/api/write_deadline.go`) gives every response 60 s from its first byte; a handler that streams for longer, or wants less, sets its own deadline through `http.ResponseController`. Never `http.TimeoutHandler` (PLAN.md §18.3)
- `middleware.RequestSize(1 << 20)` registered globally before routes
- Security headers early in middleware chain, values in `internal/securityheaders`: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, and the SPA's `Content-Security-Policy` (huma's docs page replaces it with its own). HSTS is set by the TLS proxy, not the Go server (`docker/Caddyfile`, `HSTS_MAX_AGE`)
- Background goroutines from handlers: `context.WithoutCancel(r.Context())` — never `r.Context()` directly (cancelled when response is sent)

**Binary init (`cmd/cvert-ops/main.go`)**
- `import _ "time/tzdata"` — embeds IANA timezone database (distroless container has no `/usr/share/zoneinfo`)
- `import _ "github.com/KimMachineGun/automemlimit"` — auto-sets GOMEMLIMIT from cgroup limit; prevents OOM-kill in containers
- pgxpool: `DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe` for PgBouncer transaction-mode compatibility; never simple protocol, which sends `[]byte` as `bytea` and breaks every jsonb write
- DB connection retry loop on startup — Postgres isn't ready immediately in Docker Compose

## Conventions

- API base path: `/api/v1`, org context in URL path: `/api/v1/orgs/{org_id}/...`
- Error format: RFC 9457 Problem Details (huma auto-generates)
- Cursor-based pagination ordered by `date_modified_canonical` desc, `cve_id` tiebreak
- Account emails keep the case they were typed in and are unique ignoring case (`users_email_lower_uq` on `lower(email)`): look one up in SQL with `lower(email) = lower(@email)`, never by folding case in Go
- UUIDv4 PKs for org-scoped tables; `cve_id` text PK for CVE tables
- Migrations: one up/down SQL pair per change via `golang-migrate`; embedded via `embed.FS`
- Static queries: sqlc in `.sql` files. Dynamic DSL queries: squirrel (parameterized, never string concat)
- RBAC roles: owner > admin > member > viewer (permission matrix in PLAN.md 7.3)
- Registration mode: configurable via `REGISTRATION_MODE` env var (`invite-only` default)
- Keep code idiomatic Go with extra comments/docs for clarity
- This is a security product — no shortcuts on input validation, auth checks, or tenant isolation

## Linter Suppressions

**Before adding any `//nolint` comment or `golangci.yml` exclusion, first try to fix the underlying code.** Suppressions are only justified when:
1. The warning is a **confirmed false positive** (e.g., gosec G704 taint analysis on `httptest.Server.URL`, which is not user-controlled data)
2. The risk is **architecturally controlled** at a higher level (e.g., G304 file-path warning in the embed/iofs context where paths are not user input)
3. The fix would be **disproportionate** to the actual risk in context

When suppression is necessary, prefer **inline `//nolint:linter // reason`** over global config exclusions. Inline suppressions are visible to reviewers, scoped to exactly the affected line, and force documentation of the reason.

**Known golangci-lint v2 limitation:** `exclude-rules` with `path` patterns do not reliably suppress `gosec` or `noctx` rules. Use inline `//nolint` comments for these linters in test files.

**Known confirmed false positives in this project:**
- `gosec G704` on `httptest.Server.URL` in test files — test framework URLs are not user-controlled input
- `gosec G117` on config struct fields — env-var backed config is not a hardcoded secret
- `gosec G304` on `iofs`/`embed.FS` paths — paths come from the embedded filesystem, not user input

## Development Workflow

**Commit frequently** — aim for small, focused commits that are individually CI-passing. Each logical unit (a package, a migration, a handler) should be its own commit. Large commits make review harder and lose context if context is compacted.

**Add an entry to `dev/implementation-log/` after each commit** — one new file per entry, named `YYYY-MM-DDTHHMMZ-<slug>.md` (naming rules in `dev/implementation-log/README.md`). Record what was built, key implementation decisions, gotchas discovered, and quality check results. This is the primary mechanism for preserving context across compacted sessions.

## Project Layout

```
cmd/cvert-ops/       # cobra CLI entry points
cmd/cvert/           # cvert, the REST API's command-line client (docs/client.md); links no server package
internal/ai/         # LLM client (Gemini) + quota
internal/alert/      # alert DSL compiler + evaluator
internal/api/        # huma HTTP handlers + middleware
internal/apiclient/  # Go API client; gen/ is generated from openapi.json (go generate ./internal/apiclient/gen/)
internal/audit/      # audit logging
internal/auth/       # JWT, OAuth, API keys, argon2id
internal/config/     # caarlos0/env config structs
internal/crypto/     # cryptographic helpers
internal/dbutil/     # nullable type conversion helpers (database/sql)
internal/ecosystem/  # canonical package ecosystem names and package name folding
internal/doctor/     # system health check framework (CLI + API)
internal/feed/       # feed adapters (nvd, mitre, kev, osv, ghsa, epss, vendor)
internal/ingest/     # feed ingestion orchestrator
internal/log/        # context-aware slog helpers (request correlation)
internal/merge/      # CVE merge pipeline
internal/metrics/    # Prometheus counters/histograms
internal/notify/     # notification channels + delivery
internal/report/     # report generation
internal/retention/  # data retention policies
internal/search/     # FTS + facets
internal/secure/     # security event pipeline (actions stored at once, other events rate-limited)
internal/store/      # repository layer (sqlc + squirrel)
internal/testutil/   # shared test helpers
internal/textclean/  # strips markdown links, HTML tags and control characters from untrusted text
internal/tier/       # subscription tier logic
internal/version/    # version checks against affected ranges, by ecosystem
internal/worker/     # job queue + goroutine pool
migrations/          # SQL files (embedded)
tools/               # separate Go module pinning build tools (oapi-codegen); run with go tool -modfile=tools/go.mod
web/                 # Vue 3 SPA (Vite + TypeScript + Tailwind 4)
dev/                 # plans, research, bug hunts, test coverage reports
```

## Skills & Subagents

Use these proactively — don't wait to be asked.

**Workflow skills** (invoke with the Skill tool):

| Skill | When to use |
|-------|-------------|
| `superpowers:brainstorming` | Before any new feature or creative work |
| `superpowers:writing-plans` | Before multi-step implementation when requirements exist |
| `superpowers:test-driven-development` | When implementing any feature or bugfix |
| `superpowers:systematic-debugging` | When encountering any bug, test failure, or unexpected behavior |
| `superpowers:verification-before-completion` | Before claiming work is done or creating commits/PRs |
| `superpowers:requesting-code-review` | After completing a major feature or before merging |
| `superpowers:receiving-code-review` | When receiving code review feedback, before implementing suggestions |
| `superpowers:finishing-a-development-branch` | When implementation is complete and ready to integrate |
| `superpowers:using-git-worktrees` | Before starting feature work that needs branch isolation |
| `superpowers:executing-plans` | When executing a written implementation plan in a new session |
| `superpowers:dispatching-parallel-agents` | When facing 2+ independent tasks suitable for parallel agents |
| `superpowers:subagent-driven-development` | When executing plans with independent tasks in the current session |
| `commit-commands:commit` | When creating a git commit |
| `commit-commands:commit-push-pr` | When committing, pushing, and opening a PR |

**Project-specific skills**:

| Skill | When to use |
|-------|-------------|
| `bug-hunt-cycle` | Full bug hunt → cross-validate → fix plan. Use when finishing a phase or auditing code |
| `coverage-cycle` | Full coverage review → cross-validate → fix plan. Use when finishing a phase or auditing tests |
| `health-review-cycle` | Full health review cycle → cross-validate → fix plan. Use periodically or before milestones |
| `schema-review` | Before writing any migration SQL — audit the design first |
| `migration` | After schema-review passes — generates the actual SQL migration files |
| `feed-adapter` | Before scaffolding a new feed adapter |
| `pitfall-check` | Before committing significant business logic |
| `plan-check` | Before merging any feature — specify the PLAN.md section |
| `security-review` | Before merging auth, webhook, tenant-isolation, or public API code |
| `dependency-check` | Before adding any new dependency or specifying one in a plan |
| `implementation-log` | When finishing a phase or feature block — writes a structured entry file to `dev/implementation-log/` |
| `project-health-review` | Periodic critical review — adversarial multi-agent quality assessment |

**Subagents** (invoke via `Agent` tool):

| Agent | When to use |
|-------|-------------|
| `feed-researcher` | Research a CVE data source API before implementing its adapter |
| `plan-auditor` | Full compliance audit across multiple PLAN.md sections |
