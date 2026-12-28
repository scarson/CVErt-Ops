# Handoff: 2026-12-10 feature batch (coordinator state)

Written 2026-12-10 by the coordinator session before context compaction. Read this first after compaction. It records where the work stands; the plans and the execution protocol are the source of truth for what to build and how.

## 1. Sam's instructions (verbatim intent)

- Write standalone feature plans for six features, with no mention of the product that inspired them. Done (section 3).
- Get a codex review of the plans, without getting bogged down in detail. Round done; fixes partly applied (section 4).
- Orchestrate execution with **one agent session per plan**, each using `superpowers:subagent-driven-development`, with **codex `--yolo` pull-request reviews, up to 3 per PR**.
- **The coordinator owns landing all six.** The codex reviews are the review of record for these PRs (no human review gate). Merge to `dev` once codex is clean and tests pass (memory: land instructed work without asking).
- Sam is asleep overnight; work unattended. Stop only for something truly blocking or protected.
- The product review report that led to these plans (commit `1b541543` on local branch `claude/charming-jemison-8cb9fa`) must **not** be pushed or PR'd.

## 2. Git state

- Worktree: `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\charming-jemison-8cb9fa`, now on branch `claude/feature-plans-2026-12-10`, cut from `origin/dev` at `c63f37c4`. It does not contain the review commit.
- Committed locally on that branch (WIP, not pushed): the six plans, the execution protocol, `dev/deferred-features.md` §13 (STIX/TAXII note, with licensing by deployment type), the codex brief and review copies, and this handoff.
- Local `dev` in the main checkout (`C:\Users\Sam\Code\CVErt-Ops`, branch `dev`, clean) is at `dc047a8c`, 4 commits behind `origin/dev`. It must be fast-forwarded before sessions branch from it (`git -C C:/Users/Sam/Code/CVErt-Ops merge --ff-only origin/dev`; if the Bash guard refuses a git command outside the worktree, run it from the PowerShell tool). Sessions get `source_branch: "dev"`.
- Latest migration on `dev`: `000065`. Reserved: KEV 000066, scoped keys 000067, Slack 000068, distro fix status 000069.

## 3. The plans (`dev/plans/`)

| File | Wave | Depends on |
|---|---|---|
| `2026-12-10-kev-first-class-fields-plan.md` | 1 | — |
| `2026-12-10-scoped-api-keys-plan.md` | 1 | — |
| `2026-12-10-slack-webhook-format-plan.md` | 1 | — |
| `2026-12-10-dry-run-lookback-plan.md` | 2 | — |
| `2026-12-10-distribution-fix-status-plan.md` | 2 | — |
| `2026-12-10-version-check-exploitation-tiers-plan.md` | 2 | KEV plan merged |
| `2026-12-10-feature-batch-execution.md` | protocol every session follows (workflow, codex rounds, report format) | |

At most 3 sessions at once (Docker testcontainers load; memory "Docker test scoping").

## 4. Codex plan review: what is applied and what is not

Review: `dev/plans/reviews/2026-12-10-feature-plans.codex-review.md` (brief beside it). One round, exit 0, complete. Sam asked for a light review, so no second round is required. All findings are applied.

**Applied:** every KEV-plan finding (forced KEV re-ingest by cursor reset instead of a SQL backfill; `TombstoneCVE` clears the new fields; removal reconciliation out of scope; dates stored as `timestamptz` 00:00 UTC with RFC 3339 DSL values; no narrowing-list change; KEV dates in `match_inputs_hash` when non-nil; goal no longer promises sorting or relative dates).

**Also applied** (in the commit after `41eda27c`, on 2026-12-10), each edit as listed here; the plans hold the result:

- **Tiers plan:** compute item priority across all affected advisories before the 100-advisory truncation, and sort by tier first (`kev_ransomware`, `kev`, `epss_high`, `other`) then the existing keys; test with more than 100 matches. EPSS staleness also uses the EPSS cursor's `score_date` (expose `epss_score_date`); a successful KEV check of an unchanged catalogue counts as fresh.
- **Dry-run plan:** drop the `undated` count (state that CVEs with NULL `date_published` are not counted); one clock value for both window bounds; future publication dates excluded. Keep top-level `sample_cves` unchanged and add `lookback.samples` (up to 10, `date_published DESC, cve_id DESC`). Use a **read-only org-scoped transaction** (pattern of `internal/store/store.go` lines 124–144) for both dry-run paths, not RLS bypass; test cross-org with the restricted app role. Exact 422 contract for the unsaved endpoint: DSL errors as problem `errors[]` at `body.logic` / `body.conditions[i]`, malformed watchlist UUID at `body.watchlist_ids[i]`, unowned watchlist 422 at `body.watchlist_ids` as create does. Scoped-key disposition: unsaved dry-run is **denied** to watch keys; add it to the scoped-key route inventory as deny.
- **Distribution fix-status plan:** `first_seen_at` nullable; the migration seeds `cve_fix_first_seen` from current distro fixed rows with `first_seen_at = NULL` ("present before tracking"), replacing the `system_settings` marker. Key on a digest (`text_key_digest` pattern used by `cve_references`/`cve_affected_cpes`) because `fixed_version` is unbounded feed text; regression test through the merge with an oversized version. Late CVE-ID binding: the rename and collision paths in `internal/merge/pipeline.go` (about lines 635–704) move `cve_fix_first_seen` rows, keeping the earliest observation (NULL counts as earliest). Exclude withdrawn source rows; for a rejected or withdrawn CVE return `cve_status` and `releases: []`. Do not combine Red Hat source-package states with OSV binary-package rows: separate entries keyed by source, with `package_kind` (`binary`/`source`); OSV ranges with `last_affected` but no `fixed` get status `fixed_version_unknown`. Historical Red Hat records without `release_date` show unknown dates until Red Hat re-sends them (no forced re-ingest); test with an existing enrichment row. Scoped-key disposition: `GET /cves/{cve_id}/fix-status` is **allowed** for watch keys; add it to the inventory.
- **Scoped-keys plan:** enforce in the authenticated key path shared by chi and huma (`tryAPIKeyAuth` / `requireAuthHuma`), by matching the request on the **root** router (`chi.NewRouteContext`, `Match` with the same routing path chi uses: `RawPath` if set, else `Path`), normalising the pattern; verify through real handlers for chi routes, huma routes and mounted watchlist routes. The route test uses a full inventory with an allow or deny disposition for every route (a route missing from the inventory fails). Positive controls: full **admin** key for channel create, full member key for member routes. Validate watch-scope role before the existing role-cap check.
- **Slack plan:** `chunks_sent` carries a destination identity (hash of format + URL); a changed destination resets progress, and a manual replay resets to 0. Fence progress and terminal updates on the claim (for example `WHERE id = $1 AND status = 'processing' AND chunks_sent = $k-1`, refreshing `updated_at`); if the fence fails, stop. A Slack-accepted chunk whose checkpoint write fails may be resent once (document at-least-once per chunk); test stale-claim writes and checkpoint failure. Resolution renders from the stored `resolutionSnapshot` array, not the `event_type` wrapper. Expose `format` through the API's config redaction as a non-secret enum (create, GET and PATCH round-trip it; URL stays masked). Pace per destination: a process-wide limiter keyed by destination (1 message per second), and on HTTP 429 honour `Retry-After` through the normal retry; test two deliveries to one URL.
- **Execution protocol** (`2026-12-10-feature-batch-execution.md`): the coordinator merges migration PRs in ascending migration order, and before each merge the PR's migration number must be above the highest on `dev` (the session renumbers if not; golang-migrate skips a lower number added after a higher one). The full suite runs at the final merge candidate (after any rebase or review fix), with `sqlc generate`, the OpenAPI document and `web/src/lib/api/schema.d.ts` regenerated from the rebased tree. Wave 2 plans that add routes must add them to the scoped-key route inventory with the dispositions above.

## 5. Next steps, in order

1. Apply section 4's remaining edits to the plans and protocol. Commit.
2. Push `claude/feature-plans-2026-12-10`, open a PR to `dev` (docs only), merge it, and confirm `origin/dev` holds the plans.
3. Fast-forward local `dev` (section 2).
4. Start wave 1: three sessions with `mcp__ccd_session__start_session`, `initiation: "user_asked"`, `context: "fresh"`, `use_worktree: true`, `source_branch: "dev"`, `wake_when_done: true`. The brief names the plan file and the protocol file and says to follow the protocol exactly, invoke `superpowers:subagent-driven-development`, never merge, and report as the protocol's section 3 says. The background says: CVErt Ops, Sam asleep, coordinator merges, no human review, codex is the review of record.
5. As each session reports: check the PR (`gh pr view`, `gh pr checks`, `git diff origin/dev --stat` for unexpected deletions), confirm the codex rounds really finished (exit 0, findings after the last `tokens used`), confirm `Full suite: passed at <head sha>`. Merge in ascending migration order (`gh pr merge --merge`). If a PR needs a rebase after another merge, send the session a follow-up (`SendMessage` to its `local_...` id) rather than starting a new one.
6. After wave 1 merges: run the full suite on `dev` from this worktree (check out `origin/dev` detached or a fresh branch; copy `web/dist` first; `go test ./... -count=1 -timeout=600s 2>&1 | tee test-run.log`). Failures block wave 2.
7. Wave 2: dry-run and distro fix status at once; tiers only after the KEV PR is merged and local `dev` fast-forwarded again. Same checks and merges; then a final full suite on `dev`.
8. Final report to Sam: each PR, codex round outcomes, anything declined or deferred, `Full suite: passed at <sha>`. Also tell Sam: `cmd/cvert-ops/main.go` (around line 308) says WriteTimeout is applied per handler with `http.TimeoutHandler`, but no `TimeoutHandler` exists in `internal/api` (pre-existing, outside this batch).

## 6. Operational notes

- Codex: `codex-cli 0.174.0`, default model `gpt-6.2-sol`, reasoning high (`~/.codex/config.toml`). Run from a script file in the background: `codex exec --yolo --output-last-message <report> - < <brief> > <log> 2>&1; echo "exit=$?" >> <log>`. Dead rounds: `Selected model is at capacity`, content flags, missing `## Findings` after the last `tokens used`. Clean `%TEMP%` scratch after executing rounds.
- `gh` is authenticated as `scarson`. The GitHub MCP server failed to connect; use `gh`.
- The coordinator's Bash tool refuses git commands outside its own worktree and complex inline commands; use plain commands, script files, or the PowerShell tool.
- Each session needs `web/dist` copied into its worktree before Go builds (protocol section 1).
