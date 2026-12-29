# CVErt Ops — Deferred Features Research Notes

> **Date:** 2026-02-22
> **Source:** Gemini Pro architectural review rounds 46–52 of PLAN.md
> **Purpose:** Capture research findings and design sketches for features that are explicitly deferred from MVP (Phase 0–5). These are not implementation requirements — they are recorded to preserve design thinking and prevent re-research.

---

## How to Use This Document

These notes are reference material for when deferred features are prioritized. Each section describes:
- **The feature** — what it is and why it was proposed
- **Design notes** — key decisions and pitfalls identified during review
- **Findings from review** — traps to avoid when implementing

Nothing in this document is required for MVP. When a section is promoted to active development, migrate its relevant decisions and pitfalls into PLAN.md and implementation-pitfalls.md.

---

## 1. Frontend UI/UX

*Corresponds to PLAN.md §20 (Frontend). These notes extend §20.2 (Pages) with design detail.*

### 1.1 CVE List View — Information Density

**Design:** Use a dense data-grid primary view (e.g., TanStack Table) rather than card-based layouts. Every row should be actionable without a page transition.

**Key features identified:**
- **Sparklines in rows:** Show EPSS score trend for the last 7 days alongside each CVE. A rising trend indicates an actively exploited or newly-publicized vulnerability. The underlying data (daily EPSS snapshots) needs a `epss_history` table if this is implemented — `cves.epss_score` is only the current value.
- **Contextual hover popover:** Hovering over a CVE ID renders a "Quick-Peek" overlay (summary, affected CPEs, primary exploit link) without navigation. Requires a lightweight API endpoint returning only the fields needed for the popover — not the full CVE detail.
- **Deep-linking / URL-state serialization:** Every filter, search term, and sort order must be mirrored in URL query parameters (e.g., `?search=exchange&min_score=9.0`). Shareable links preserve exact state across users and sessions. Implement before adding any filter UI; retrofitting is painful.

### 1.2 CVSS v3.1 / v4.0 Dual-Score Visualization

**Design:** Split-color severity badge — left half represents CVSS v3.1, right half CVSS v4.0. Visual delta indicator (pulse or high-contrast border) when v4.0 elevates severity tier above v3.1.

**Key feature:** "Human-Readable Vector Map" — clicking the badge expands a decoded view translating `CVSS:4.0/AV:N/AC:L/AT:N...` into plain English. Backend already stores `cvss_v3_vector` and `cvss_v4_vector`; the decoder lives entirely in the frontend.

**Pitfall:** The `cves` table stores both scores but not the historical delta. If this feature needs to show when a score *changed* (e.g., "upgraded from High to Critical"), the merge pipeline needs to emit a score-change event or the frontend needs to diff against `alert_events`.

### 1.3 CPE Wildcard Builder (Search UX)

**Design:** Tokenized faceted search bar for CPE queries. The user selects vendor → product → version using autocomplete, rather than typing raw CPE strings.

**Key features:**
- Autocomplete pulls from the `cve_affected_cpes` column data — need a vendor/product facet API backed by a distinct-values query with caching.
- Wildcard `*` rendered as a distinct "Any Version" tag to prevent wildcard blindness.
- The NVD CPE dictionary (separate from `cwe_dictionary`) would power full autocomplete. If not ingested, autocomplete can only offer values already in the corpus.

### 1.4 Alert Rule Dry-Run Sidebar

**Status:** built as the "Preview" panel of the rule editor (`web/src/components/alertRules/DryRunPanel.vue`), beside the form on wide screens and below it on others. It shows the number of matching CVEs published in the last 7, 30, 90 or another number of days (1–365), by severity and by week, how many are in CISA KEV, and the newest of them.

**It runs on a button, not while the user types:** a server process runs at most 2 dry runs at once, for all organizations together, and one may take 10 seconds, so a request after each pause in typing would take the slots from others. After a change to the rule, the panel says that the rule has changed since the preview.

**API:** PLAN.md §10.6 (Rule Validation & Dry-Run Endpoints) is the specification. `POST /api/v1/orgs/{org_id}/alert-rules/dry-run` runs an unsaved rule (`logic`, `conditions`, `watchlist_ids`) and is the endpoint the panel calls, for a stored rule too; `POST /api/v1/orgs/{org_id}/alert-rules/{id}/dry-run` runs a saved rule. Both take an optional `lookback_days` (1–365) and then return a `lookback` block with a total, weekly counts, severity buckets, a CISA KEV count and up to 10 sample CVE IDs for CVEs published in the window.

**Constraints for the panel:**
- The look-back counts matches on current data, not alerts or notifications, and is not a replay of past state (`basis: "current_data_published_in_window"`). The panel says "N CVEs published in the last D days match this rule", not "would have triggered N alerts".
- When `lookback.partial` is true the candidate cap was exceeded and the counts are absent; the panel says that the rule is too broad to estimate.
- The server runs at most 2 dry-runs at once and answers 503 with `Retry-After: 1` beyond that, and 503 `urn:cvert:error:dry_run_time_limit` for a query over 10 s. The panel shows both as "Estimate unavailable", not as a rule error; after the first it tries once more when `Retry-After` has passed.

**Pitfall (already in PLAN.md §10.6):** Dry-run runs in a read-only transaction. Never commit to `alert_events`.

### 1.5 Notification Dead-Letter Office (Actionable Audit Center)

**Design:** A "System Health" persistent indicator in the global navigation. If any background delivery has failed, a non-intrusive alert icon appears. Clicking opens a dead-letter view showing: exact failed payload, error from the destination server, and a one-click Retry button.

**Status:** the view is built, the indicator is not. The delivery log (`/settings/deliveries`) and a channel's page list the deliveries with a status filter; each shows its payload and last error, and an admin or owner can send a failed one again. They use `GET /api/v1/orgs/{org_id}/deliveries`, `GET .../deliveries/{id}` for the payload, and `POST .../deliveries/{id}/replay`.

**Pitfall:** The global navigation icon requires a lightweight "health summary" API endpoint (e.g., `GET /api/v1/orgs/{org_id}/health`) returning the count of dead-letter deliveries. Polling the full delivery list is too expensive for a nav badge.

### 1.6 Protocol / Security Health Check on Login Screen

**Design:** Before the login form renders, JavaScript checks `window.location.protocol`. If it is `http:` and the host is not `localhost`, display a warning banner: *"Warning: You are accessing this over an insecure connection. Session cookies may be blocked by your browser."*

**Rationale:** Self-hosted operators frequently skip TLS configuration and then report "I can't log in" bugs. This surfacing prevents most such support tickets (see PLAN.md §7.1 for the `COOKIE_SECURE` env var requirement — this UI warning is the frontend complement).

### 1.7 Critical Revocation Double-Confirmation

**Design:** Destructive actions on "live" resources (deleting an active API key, removing an alert rule) require the user to type the key's name or the word `REVOKE` to confirm. Standard confirm dialogs are clicked through without reading.

**Scope:** API key deletion, active alert rule deletion, org member removal. NOT required for deletion of drafts or inactive resources.

**Status:** `ConfirmDialog` (`web/src/components/ConfirmDialog.vue`) can ask for a phrase. These ask for one:
- deleting an alert rule that is active or activating: the rule's name
- deleting the SSO connection: its display name
- deleting the SCIM configuration: the organization's name

Removing an MFA method asks for the current password. The other confirmations, removing a member included, are dialogs without a phrase, and some actions, such as removing a watchlist item, have none. The SPA has no page for API keys.

---

## 2. SBOM (Software Bill of Materials) Support

*This is a post-MVP feature track. No SBOM support is included in Phases 0–5.*

### 2.1 Why SBOMs

SBOMs transform CVErt Ops from reactive search to proactive continuous monitoring. Instead of a user searching for "Log4j," the system already knows they have it and alerts the moment a new CVE is published. As of 2026, SBOMs are a compliance requirement in many regulated industries (US Executive Order 14028, EU Cyber Resilience Act).

### 2.2 Format Support

**CycloneDX (primary):** OWASP standard, security-focused. Native support for VEX (Vulnerability Exploitability eXchange), which declares whether a vulnerability is actually reachable in deployed code. Parse as CycloneDX JSON.

**SPDX (secondary):** Linux Foundation standard, compliance/legal focused. ISO standard, required for large enterprise procurement. Provide a conversion wrapper from SPDX 3.0 to the internal normalized format rather than a full native parser.

### 2.3 Identity: PURL vs. CPE Dual-Stack Matching

**The problem:** CPEs are the language of NVD; PURLs (`pkg:npm/lodash@4.17.21`) are the language of developers and the OSV database. Modern SBOMs often omit CPEs. Old vulnerability databases often omit PURLs.

**Design:** "Precision-first" dual-stack matching:
1. Extract both PURLs and CPEs from the SBOM.
2. Attempt PURL match against `cve_affected_packages` first (OSV-sourced data; high precision for ecosystem packages).
3. Fall back to CPE fuzzy match against NVD-sourced `cve_affected_cpes` if no PURL match.

**Pitfall:** PURL matching requires normalizing package names (lowercase, stripping namespace separators, etc.) against the `cve_affected_packages.package_name` field. The normalization rules differ per ecosystem (npm is case-insensitive, Go module paths are case-sensitive, PyPI normalizes `_` and `-` as equivalent).

### 2.4 VEX Reachability Engine

**Design:** If an uploaded CycloneDX SBOM includes VEX statements (`status: not_affected`), those CVEs are suppressed in the UI and excluded from alert delivery for that asset.

**UI treatment:** "Dim" or strikethrough suppressed vulnerabilities; add a toggle "Show only exploitable components" that hides VEX-suppressed rows entirely. This reduces a list of 500 alerts to ~5 actionable items.

**Backend table:** `sbom_vex_suppressions(asset_id, cve_id, vex_status, justification_text, ingested_at)`. Alert delivery checks this table before fanning out.

### 2.5 Asset Version Tracking (SBOM Drift)

**The problem:** CI/CD pipelines upload a new SBOM on every build. Without version tracking, the database accumulates thousands of "assets" (one per build), making the dashboard unusable within weeks.

**Design:** `software_assets` table with a stable `asset_key` (e.g., `org-name/service-name`) plus a version sequence. All uploads for the same `asset_key` are versions of the same asset.

```sql
CREATE TABLE software_assets (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES organizations(id),
    asset_key   text NOT NULL,           -- stable: "repo/service"
    display_name text NOT NULL,
    current_version_id uuid NULL,        -- FK to software_asset_versions
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE(org_id, asset_key)
);

CREATE TABLE software_asset_versions (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id    uuid NOT NULL REFERENCES software_assets(id),
    version_tag text NOT NULL,           -- CI build tag, git SHA, semver, etc.
    sbom_format text NOT NULL,           -- 'cyclonedx', 'spdx'
    sbom_sha256 text NOT NULL,           -- content hash; dedup re-uploads
    component_count int NOT NULL,
    ingested_at timestamptz NOT NULL DEFAULT now()
);
```

The UI defaults to showing the `current_version_id` stats. A "History" toggle shows version-over-version vulnerability delta (did we fix the Log4Shell? did we introduce a new critical?).

**Pitfall — ephemeral build name collision:** If users tag SBOMs with CI build IDs as the asset name (e.g., `build-1234`), every commit creates a new asset. The UI enforces that `asset_key` must be a stable identifier. The CLI should enforce this with a `--asset-key` required flag (not `--name`), with documentation explaining the distinction.

**State transfer on version upgrade:** When `production-v2.sbom` is ingested, any "Acknowledged" or "Ignored" status for a component that hasn't changed carries forward to v2 automatically. This prevents analysts from re-triaging hundreds of unchanged low-priority CVEs after every release.

### 2.6 Dependency Tree (Ghost Dependency Forensics)

**Design:** In the CVE detail view for a matched SBOM component, show the full dependency lineage: `Your App → Web Framework → JSON Parser → VULNERABLE LIBRARY`. This tells an engineer whether they need to update the vulnerable library directly, or a parent dependency that bundles it.

**Backend dependency:** CycloneDX SBOMs include `dependencies` elements mapping each component to its dependents. This needs to be stored and queryable — a `sbom_dependency_graph(version_id, component_purl, depends_on_purl)` edge table. Graph traversal to find the path from the root to a vulnerable leaf.

### 2.7 `cvert-cli` — Companion CLI Specification

A single statically-linked Go binary for SBOM ingestion from CI/CD pipelines.

**Tech stack:** Cobra (subcommands) + Viper (`.cvert.yaml` config + env var support).

**Commands:**

`cvert-cli auth login`
- Initiates OAuth2 Device Code flow (browser-based).
- Stores tokens in OS keychain (`keybase/go-keychain` or `zalando/go-keyring`).
- Silently refreshes tokens mid-operation without failing the build.

`cvert-cli upload [FILE]`
- Flags: `--asset-key` (required, stable identifier), `--env` (prod/staging), `--format` (auto-detected if omitted), `--api-key` (for CI; alternative to keychain auth).
- Calculates SHA-256 of file before upload; server deduplicates by hash.
- Streams upload; no buffering into memory.

`cvert-cli scan [FILE]`
- "Dry run" — sends SBOM to ephemeral `/api/v1/sboms/scan` endpoint (not persisted).
- Returns JSON or table-formatted list of matched CVEs.
- Intended for pre-commit hooks.
- Exit codes: `0` = success (no criticals found), `1` = criticals found (break the build), `2` = network/API error (build continues, team alerted).

**CI/CD example (GitHub Actions):**
```yaml
- name: CVErt Ops SBOM Scan
  run: |
    cvert-cli upload ./bom.json \
      --asset-key "myorg/api-service" \
      --api-key ${{ secrets.CVERT_KEY }} \
      --fail-on "critical"
```

**Pitfall — log redaction:** The CLI must redact `Authorization`, `token`, `key`, and `secret` fields from all debug/verbose output, even at the highest log level. Engineers routinely paste `--debug` output into public GitHub Issues. Replace sensitive field values with `[REDACTED]` at the logger level, not per-call-site.

**Pitfall — chunked bulk uploads:** Enterprise SBOMs (monolithic Java app with 10,000+ components) can exceed a few MB. The CLI must use multipart streaming upload rather than buffering the file in memory. The API's global 1MB request body limit (see PLAN.md §18.3) needs a separate `/api/v1/sboms/upload` endpoint with a higher limit (configurable, e.g., 50MB) specifically for SBOM ingestion.

---

## 3. Admin & Governance UI

*Additions to the org and site admin pages of PLAN.md §20.2.*

### 3.1 Org Admin: Permission Matrix View

**Design:** Replace simple role dropdowns with a visual grid mapping roles to functional areas ("Can Edit Alert Rules", "Can Upload SBOMs", "Can Manage API Keys"). Each cell is a ✓/✗.

**"Effective Permissions" view:** Clicking on any user shows their resolved permission set — what they can do right now, accounting for their role and any group memberships. Useful for security audits ("does this contractor actually have access to alert rules?").

### 3.2 Org Admin: Staging SSO Validator

**Design:** A "Test Configuration" button on the SSO setup page opens a popup that initiates a mock SAML/OIDC flow *without saving the configuration*. Displays the raw attributes returned by the IdP (`email`, `groups`, `first_name`, etc.) and shows how they map to CVErt Ops roles under the current mapping logic.

**Status:** not built. The SSO page (`web/src/views/identity/SSOSettingsView.vue`) saves without a test, and the API has no test operation. An owner checks a saved and enabled connection by linking their own account through it ("Link my account"), which takes the real path to the identity provider.

**When it matters:** a wrong configuration breaks only sign-in through the connection. The other methods (password, GitHub, Google) stay available, and a member needs one of them to link an account in the first place. Build the test before any setting that makes SSO the only way to sign in.

### 3.3 Global Admin: Background Worker Observatory

**Design:** Dedicated admin page showing the health of background workers:
- **Live queue visualization:** Real-time graph (`pending` vs. `processing` vs. `failed` jobs) for the last 24 hours. Backed by the `job_queue` table.
- **Worker heartbeat table:** Every active worker process with its current memory/CPU (via `/debug/pprof` or GOMEMLIMIT stats), and the specific job it is executing right now. Requires the worker to update a heartbeat row in a `worker_heartbeats` table every N seconds.
- **Feed kill switch:** A global button to pause feed syncing (sets a `feed_sync_paused` flag in a `system_config` table). Used during NVD outages to prevent IP bans from retry storms.

### 3.4 Global Admin: Feed Integrity Traffic Light

**Design:** Status board for each upstream feed: name, last-sync timestamp, last-sync status, and a traffic-light indicator (🟢 healthy / 🟡 delayed / 🔴 failing). "Delayed" triggers when the last successful sync was >2× the expected cadence. "Failing" triggers when `consecutive_failures > 0` in `feed_sync_state`.

**Status:** built, without "delayed", as the feed status page of the site admin (`/admin/feeds`). It shows each feed as Healthy, Failing, Paused or Never Synced, with its last success, failures in a row, last error and recent fetch logs, and it runs, pauses and resumes a feed.

### 3.5 Audit Log: Timeline View with Diff

**Design:** Chronological timeline grouped by entity (e.g., "User X edited Alert Rule Y at 14:32"). For any change to a rule, channel, or org setting, the timeline entry expands to a side-by-side JSON diff: "Old CVSS threshold: 7.0 → New CVSS threshold: 8.5."

**Pitfall — secret leak in audit log (Round 51):** The diff viewer must redact fields tagged as sensitive (Secrets, API keys, passwords). The audit logging engine must be secret-aware at write time — never record the raw new secret value, only `[REDACTED]`. If the audit log records "Old Secret: X → New Secret: Y", it turns the audit log into a credential treasure map.

---

## 4. Findings Captured from These Reviews

These review findings from rounds 46–52 are specific enough to record even though the features they apply to are deferred:

| ID | Area | Finding | Severity |
|---|---|---|---|
| F-1 | Frontend | URL state not serialized → filter state not shareable; deep links don't preserve context | Medium |
| F-2 | Frontend | CPE autocompletion needs an indexed vendor/product facet endpoint — not just a text search | Medium |
| F-3 | Frontend | `window.location.protocol` check on login prevents 90% of "can't log in" self-hosted support tickets | Low |
| F-4 | SBOM | PURL normalization rules differ per ecosystem; case-insensitive matching for npm, case-sensitive for Go modules | High |
| F-5 | SBOM | Ephemeral CI build IDs as asset names → 5,000 "assets" within a month; enforce stable `asset_key` | High |
| F-6 | SBOM | CLI debug/verbose logs print `Authorization` header → leaked API key in public bug reports; redact at logger level | Critical |
| F-7 | SBOM | Large SBOM uploads (>1MB) hit API body limit; need separate endpoint with higher limit | Medium |
| F-8 | Admin | Org Admin can downgrade or delete themselves → no remaining admin → org permanently locked | High |
| F-9 | Admin | User invitations with no expiry sit in email archives indefinitely; 72-hour hard expiry required | High |
| F-10 | Admin | Audit log records raw new secret value in diffs → credentials exposed in audit trail | Critical |
| F-11 | Admin | SSO config saved before test → one wrong field breaks SSO sign-in for the org; once SSO can be the only way to sign in, it locks out the entire org (§3.2) | High |
| F-12 | Frontend | `IN ($1...$N)` for watchlist/SBOM matching panics pgx at 65,536 items → use `ANY($1::text[])` | Critical |
| F-13 | Admin | Filter state in admin audit log / CVE list fires N separate API requests per state change; debounce 300ms | Low |

### Notes on Critical Findings

#### F-8: Last Admin Self-Revocation (Round 49)

The API must prohibit an Org Admin from changing their own role to a lower role, or deleting their own account, if they are the sole remaining admin or owner of the organization. Without this guard, a single misclick on the "Users" page can permanently lock the organization (no admin → can't invite new admins → org is stranded).

**Required API behavior:**
- `PATCH /api/v1/orgs/{org_id}/members/{user_id}` where `user_id = caller's user_id`: check if the org would have zero owners/admins after the change. If yes, return `409 Conflict` with a message explaining the constraint.
- `DELETE /api/v1/orgs/{org_id}/members/{user_id}` where `user_id = caller's user_id`: same check.
- The check must be a DB-level count — not a cached role — to handle concurrent operations.

#### F-9: Invitation Phantom (Round 50)

User invitations contain sensitive tokens (used to accept membership without a separate registration flow). Invitations that sit unaccepted for weeks or months represent long-lived secrets in email archives and corporate mail appliances.

**Required behavior:**
- All invitations have a 72-hour TTL. After expiry, the token is invalid and the invitation shows "Expired" status in the UI.
- "Resend" generates a fresh token (new UUID, new 72-hour TTL) and invalidates the old token. The invitation row is updated in-place; a new row is not created.
- The invite endpoint checks token validity before showing the acceptance page — return `410 Gone` for expired tokens, not `401`.

#### F-10: Secret Leak in Audit Log (Round 51)

The audit diff system must never record the raw value of secret fields. When an admin updates a webhook signing secret, the diff should read:
```
Before: signing_secret = [REDACTED]
After:  signing_secret = [REDACTED]
```
Not the actual values. Fields requiring redaction: any field named or tagged as `secret`, `password`, `api_key`, `token`, `private_key`. Redaction must happen at audit-log write time, not at read time — once written to the DB in plaintext, the log is already compromised.

#### F-12: `IN` Clause Overflow (covered in implementation-pitfalls.md §2.12)

This finding applies to MVP as well (large watchlists), not just SBOM features. See [implementation-pitfalls.md §2.12](implementation-pitfalls.md) for the full write-up. Summary: use `WHERE col = ANY($1::text[])` for all user-provided list membership checks; never build dynamic `IN ($1, $2, ..., $N)` clauses.

---

## 4. Future Hardening

### 4.1 memguard for In-Memory Secret Protection

All config secrets (`JWT_SECRET`, `SMTP_PASSWORD`, `GEMINI_API_KEY`, `SSO_ENCRYPTION_KEY`, OAuth client secrets) are currently held as plain `string` fields in Go process memory. This is the industry standard approach (used by Vault itself for its seal key), but it means secrets are visible in core dumps, swap files, and to processes with memory read access.

**Hardening option:** Use `github.com/awnuber/memguard` to store sensitive config fields in mlock'd, guard-page-protected memory with automatic zeroing on GC. This protects against:
- Core dump forensics
- Swap file analysis (if swap is not disabled)
- Cold boot attacks
- Non-privileged memory scanning

**Limitations:** Go's garbage collector copies objects during compaction, so secrets must be briefly decrypted into standard buffers for use (e.g., during HMAC computation). Root-level attackers can still read mlock'd memory. Protection is defense-in-depth, not absolute.

**Scope:** Requires refactoring the config loading system to use `memguard.Enclave` for all sensitive fields. This is a cross-cutting change affecting every package that reads config secrets. Not justified as a targeted change for one secret — should be done holistically or not at all.

---

## 10. Deployment Security: RLS Role Wiring (ARCH-30)

> **Added:** 2026-03-18 (pitfalls reorganization audit)
> **Pitfall:** ARCH-30 in `dev/implementation-pitfalls.md`

**The issue:** Docker Compose connects the app as the database superuser (`${POSTGRES_USER:-cvert_ops}`), which bypasses all RLS policies. The restricted `cvert_ops_app` role exists in `docker/init.sql` with `NOBYPASSRLS`, correct grants, and per-migration explicit GRANTs — but it's never wired into the application.

**Why it matters:** All code-level RLS protections (SET LOCAL, FORCE ROW LEVEL SECURITY, transaction helpers) are dormant in the default deployment. A SQL injection or tenant isolation bug has no database-level safety net.

**What needs to happen:**
1. Run full test suite against the restricted role to verify all grants are correct
2. Switch `docker/compose.yml` to use `cvert_ops_app` for the app service, superuser for migrations only
3. Uncomment and document the dual `DATABASE_URL` / `DATABASE_URL_MIGRATE` pattern in `.env.example`
4. Add a `doctor` startup check that warns if the connected role is a superuser
5. Add CI job that runs tests with the restricted role to catch grant regressions

**Risk:** If any migration is missing a GRANT, the app will get permission denied errors. The `ALTER DEFAULT PRIVILEGES` in `init.sql` is a safety net for new tables, but explicit per-table GRANTs are the belt-and-suspenders layer.

---

## 11. AI Request Log: Preserve Zero Token Counts (DB-25)

> **Added:** 2026-03-18 (pitfalls reorganization audit)
> **Pitfall:** DB-25 in `dev/implementation-pitfalls.md`

**The issue:** `toNullInt32(v int)` in `internal/store/ai.go` maps 0 to NULL, losing the distinction between "measured as 0 tokens" and "not measured."

**Why it matters:** `AVG(output_tokens)` excludes NULL rows, so zero-token responses (cache hits, empty structured responses) are invisible in cost tracking.

**What needs to happen:**
1. Change `InputTokens`/`OutputTokens` from `int` to `*int` in `ai.GenerateResult`, `ai.SummarizeResult`, `store.AIRequestLogEntry`
2. Change `toNullInt32` to accept `*int` — nil → NULL, &0 → 0
3. Update Gemini client to populate pointers only when the API provides token counts
4. Update all tests that construct these structs

**Risk:** Need to understand how the Gemini SDK represents "no token count available" vs "0 tokens" to avoid incorrect mappings. 3-4 file cascade with test updates.

---

## 12. Product Rules (MATCH-2): Items Deferred by the Design

> **Added:** 2026-11-13 (MATCH-2 design review)
> **Design:** `dev/plans/2026-11-13-product-match-rules-design.md` (section 15.2 records each decision and its rejected alternatives)

Each item says what must be true before it is worth picking up, and where that will show.

- **Re-check after a product-name table edit.** When code edits the CPE-to-CNA spelling table in `internal/check/names.go`, stored CVEs can start or stop matching product rules, and nothing re-checks them. The design's digest test fails CI on any edit to that table. The edit that first changes a match must build the worker-start re-check that design section 3.4 specifies: per-entry stored records, evaluation over CVEs under changed vendors and CPE spellings, and notification only for CVEs published in the last 30 days. *Pickable when:* a pull request edits the table and the digest test fails.
- **Watchlist "product" item type.** A watchlist item holding `vendor:product`, matched by the same SQL as the `affected.cpe_product` rule field, so several rules and digests can share one product list (PLAN.md §9.1 lists vendors and products as an optional watchlist item). It needs a migration, API and SPA watchlist changes, and an addition to the alert-event watchlist-match listing (`alertEventWatchlistMatchesSQL` in `internal/store/alert_rule.go`). *Pickable when:* a user needs one product list shared by several rules or by a digest.
- **`neq` / `not_in` on `affected.cpe_product`.** "No source names this product", for filtering noise. With name aliasing across NVD and CNA data, its meaning needs its own design (design section 3.2). *Pickable when:* a rule needs to exclude a product.
- **CNA package keys for package rules.** `cve_cna_affected.package_key` holds a CNA's `packageURL` mapped to `<ecosystem>/<name>`. On the kept full ingest 3,905 CVEs have one with no package row under that CVE, 573 of them with no GHSA or OSV source. Reading them would let `affected.package eq` match on the CNA record's day, but it changes what "package" means for a rule (design section 14). *Pickable when:* day-one package alerts for advisories that GHSA and OSV lack are wanted.
- **CNA-supplied CPEs.** 5,162 CVEs have a CPE 2.3 row in `cve_affected_cpes` that is not one of NVD's and no NVD match. Most come from a CNA's own `affected[].cpes`, a day-one source the product field does not read, because the table records no source and would add NVD's platform CPEs. *Pickable when:* a source column on `cve_affected_cpes` exists, or a product the name table cannot reach is missed.

---

## 13. STIX 2.1 / TAXII 2.1 Export

> **Added:** 2026-12-10 (review of hosted threat-intelligence products for features to borrow)

**What the standards are.** STIX (Structured Threat Information eXpression) is an OASIS JSON format for threat-intelligence objects: `indicator`, `vulnerability`, `malware`, `threat-actor`, `attack-pattern` and others, plus `relationship` objects between them. TAXII (Trusted Automated eXchange of Intelligence Information) is the OASIS HTTPS API that carries STIX. A TAXII 2.1 server publishes a discovery document (`/taxii2/`), one or more API roots, and *collections* under each root. Clients poll `GET .../collections/{id}/objects/?added_after=<timestamp>` (paged with `limit` and `next`) to fetch only new objects, and can read a lightweight `manifest` of object IDs and versions. Writes into a collection are optional; most public feeds are read-only. Media types are `application/taxii+json;version=2.1` and `application/stix+json;version=2.1`.

**Why it matters.** SIEMs and threat-intelligence platforms consume TAXII 2.1 with no custom code: Microsoft Sentinel (built-in TAXII data connector), Splunk Enterprise Security (TAXII modular input), IBM QRadar, Google SecOps (Chronicle), MISP and OpenCTI. A TAXII server is the cheapest way to put an intelligence source inside every one of them.

**What it would mean for CVErt Ops.** A read-only TAXII 2.1 server in `cvert-ops serve`, authenticated by API key, exposing at least a vulnerabilities collection: each CVE as a STIX `vulnerability` object (`external_references` for the CVE ID and advisory URLs, CVSS and EPSS as custom properties with an `x_cvert_` prefix), `added_after` mapped to `date_modified_canonical`, and the keyset cursor reused for `next`. Org-scoped collections (an org's alert events, or the CVEs matching its watchlists) are the version that would be specific to CVErt Ops rather than a copy of NVD.

**Why it is deferred.**
- CVErt Ops is a vulnerability alerting tool, not an indicator source: it holds no IPs, domains or hashes, which are what SIEM TAXII integrations mostly consume.
- Self-hosted users who want CVE data in a SIEM can already poll the REST API or receive webhook alerts.

**Licensing, by deployment.** The corpus merges NVD, MITRE, GHSA, OSV, Red Hat, MSRC, KEV and EPSS data, each under its own terms (from memory, to be re-checked when this is picked up: NVD and KEV are US government works; MITRE's CVE terms grant a broad redistribution licence; GHSA and Red Hat are CC BY 4.0; OSV carries each upstream database's licence; EPSS asks for citation; MSRC has Microsoft's own terms).
- *Single-org self-hosted:* a TAXII server feeding the org's own SIEM is internal use of data the org fetched itself, not redistribution, and raises no licence concern beyond the NVD notice the product owes anyway (PLAN.md §3.2; the SPA shows it in the footer of every signed-in page).
- *SaaS, an org passing the feed to others (an MSSP to its customers, sharing within an ISAC), or a public feed:* this is republishing to third parties. The likely obligation is attribution, which per-object `external_references` naming the originating advisory largely meets; MSRC's terms and any OSV upstream with an unusual licence need a proper check first. Hosted intelligence vendors leave collections of third-party indicators empty for this reason.

*Pickable when:* a user needs CVErt Ops data in a SIEM or TIP that speaks only TAXII, or SaaS work wants an integration story for security operations teams. For self-hosted, start with the org-scoped alert-events collection; for SaaS or onward sharing, do the per-source licence check first.

## 14. Binding Browser Sessions to the Device (DBSC)

The design spike `dev/plans/2026-12-13-session-device-binding-design.md` compares refresh-token rotation alone, DPoP and Device Bound Session Credentials (DBSC), recommends DBSC and no DPoP, sets out the session design DBSC needs, and lists the decisions for Sam. The prototype against Chrome 158 and Edge 159 on the development host (designed in `dev/plans/2026-12-13-dbsc-prototype-design.md`) ran on 2026-12-13; its results are `dev/plans/2026-12-13-dbsc-prototype-results.md`, and the spike's DBSC section includes its corrections (HTTPS even in development, a sign-in ending the earlier DBSC session in the same browser, ending a browser's DBSC session through refresh responses rather than `Clear-Site-Data`, a lower bound on the bound cookie's lifetime).

**Status:** device binding through DBSC is implemented by `dev/plans/2026-12-13-dbsc-implementation-plan.md` (Sam confirmed the spike's recommended answers on 2026-12-14; the plan's Status table records each task). PLAN.md §7.1, "Device-bound sessions (DBSC)", describes the behaviour. DPoP, in both forms, stays rejected: in Chrome on Windows a browser-held software key sits in the profile in plain text, so it does not stop a copy of the browser profile, the risk that matters most, and refresh-only DPoP would cost about 700 lines of production code for the narrower case of copied cookies without the site's storage (design spike, "Recommendation").

## 15. SPA: Recovery After a Failed Token Refresh

When the SPA's refresh fails, its refresh middleware returns the original 401 without clearing the signed-in state or navigating to sign-in (`web/src/lib/api/client.ts`, `web/src/stores/auth.ts`). A failed `fetchMe()` also leaves the auth store's user in place, and the router's guard (`web/src/router/index.ts`) sends a user to sign in only when the store has no user. So after a session ends, requests fail until the user reloads or signs out. This is independent of DBSC and applies today; under DBSC it also covers a confirmed session whose renewal has stopped for good (design spike, "SPA changes"). Found during the device-binding design spike on 2026-12-13.

*Pickable when:* any time; a small, self-contained SPA change with Vitest coverage.

## 16. Browser End-to-End Tests for Authentication

Chrome decides when to refresh a DBSC-bound session, which requests it holds for a refresh, and which cookies a provider sign-in callback carries. Go tests cannot see any of that. The only check is the manual verification run, Task 14 of `dev/plans/2026-12-13-dbsc-implementation-plan.md`, whose results are in `dev/plans/2026-12-13-dbsc-prototype-results.md`. A standing headless-Chrome suite would rerun the sign-in, renewal, logout and provider-callback cases on every auth change. It needs a test OIDC provider. `dev/research-findings/browser-e2e-oidc-test-provider.md` compares the options and recommends navikt/mock-oauth2-server, after a dependency check. Recorded on 2026-12-14.

*Pickable when:* auth or session code changes often enough that a manual browser run before each such PR costs more than building the suite.

## 17. SSO Issuer URL: Unguarded Outbound Requests

`getOIDCProvider` (`internal/api/oauth_oidc.go`) runs OIDC discovery with Go's default HTTP client, which follows redirects. The SSO connection endpoints (`internal/api/sso.go`) accept any non-empty `issuer_url`. So an org owner on the enterprise tier can make the server fetch any loopback or internal address, and the JWKS and token requests then go wherever the discovery document points. Outbound webhooks already go through `doyensec/safeurl`; SSO requests do not. Found on 2026-12-14 by the DBSC browser verification run (Task 14 of `dev/plans/2026-12-13-dbsc-implementation-plan.md`): its local provider at `http://127.0.0.1` was accepted with no setting. The fix will:
- validate the issuer URL (`https`, a host, no userinfo);
- send every SSO request through a safeurl-guarded client with redirects off;
- allow loopback only in tests.

**Status:** fixed on the DBSC branch on 2026-12-14. SSO connection create and update refuse an issuer that is not an absolute `https` URL with a host, or that has user information or a fragment, or that names `localhost`, `*.local`, `*.internal` or a loopback, private, link-local or unspecified IP literal (`validateIssuerURL`, `internal/api/sso.go`). Discovery, the key fetch and the code exchange go through a `notify.BuildSafeClient` client (redirects off, 10-second timeout, private addresses blocked, ports 80 and 443 only) whose response bodies are capped at 1 MiB. Instead of a test-only loopback allowance, the operator settings `SSO_PRIVATE_HOSTS`, `SSO_PRIVATE_CIDRS` and `SSO_PRIVATE_PORTS` allow a listed identity provider on a private network, with the rules of the `WEBHOOK_PRIVATE_*` settings, and the tests list their mock provider through them. The provider cache holds at most 1,000 issuers. PLAN.md §7.2, "SSO outbound requests", and implementation-pitfalls.md AUTH-37 (tenant-configured identity provider URLs are SSRF targets) describe the result.

## 18. Version Check: Recognize Patched Builds from Backport Vendors

Some vendors sell old releases with security fixes added, and mark such a build in its version: `1.26.20+aikido.5` is a patched build of the PyPI release `1.26.20`. The version check reports it as affected by every vulnerability of `1.26.20`, because a PyPI local label is ignored against a bound that has none (PLAN.md §9.2). That is the safe answer, and wrong for the vulnerabilities the vendor fixed.

When a build comes from a known backport vendor and that vendor's own records say a vulnerability is fixed in it, the check would report it as fixed by the vendor's patch and name the source.
- The label alone clears nothing. For Root.io's rebuilds of a distribution's packages the check already answers `cannot_evaluate` where it would have cleared one (`ecosystem.IsSeparateBuild`). An unknown label, or a vulnerability the vendor does not list, stays affected.
- Not checked: which vendors publish records that a program can read, their terms, and how each marks its builds in ecosystems other than PyPI.
- Done when a real patched build is cleared only for the vulnerabilities its vendor lists, and a made-up label clears nothing.

Recorded on 2026-12-28. Low priority.

*Pickable when:* a user runs patched builds from a vendor that publishes such records.

## 19. Agent Skill: Does This Warning Matter?

A skill for a future CVErt Ops agent plugin. For each version check result, and later each open alert, the user's agent reads the user's own code and answers reachable, not reachable or cannot tell, with the file and line. It asks CVErt Ops for the affected range and the fixed version, through the `check_components` MCP tool. The code stays with the user's agent; CVErt Ops never receives it. This differs from §2.4, which reads reachability statements someone else wrote into an SBOM.

- "Not reachable" needs evidence, and a second agent that tries to disprove it. "Cannot tell" counts as reachable.
- The skill never closes an alert.
- **Needs:** nothing new to work from version check results. Working from alerts needs versions on watchlist items (§20). Saving an answer needs triage notes (PLAN.md §19.5, not built); until then the skill writes a local report.
- Done when, on a project whose answers were reviewed independently, it marks nothing reachable as safe.

Recorded on 2026-12-28.

*Pickable when:* work on the agent plugin starts.

## 20. Versions on Watchlist Items

**The first slice is built** (2026-12-28): package items of language ecosystems take a version or a package URL, and match only what the version check lists for it. PLAN.md §9.2 ("Items with a version") has the rules, `dev/plans/2026-12-28-watchlist-item-versions-design.md` the design and Sam's decisions, and the implementation log the measurements. The second slice (same day) shows versions in the web UI: the add dialog takes one, a list shows it, and a rule's matches name the matching items. The third slice names the matching packages with their version and fix in messages, with a mark for a match that is not confirmed (PLAN.md §11.4, matched packages). The fourth slice (2026-12-29) fills a list from a Trivy report or a CycloneDX document with `cvert` (`docs/client.md`, "Changing a watchlist's items").

**Possible later slices:**
- Linux packages. An item can name a distribution without a release, and one version has a meaning only within a release.
- CPE products such as nginx.

**Relation to earlier decisions.** This is not the inventory that the client design left out (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` section 1): it stores no hosts and tracks no findings. Filling a list from a scan keeps to that: it replaces the items of one watchlist, and nothing else about the scan is sent or stored. A list with versions is also smaller than the `software_assets` tables of §2.5, which build history, a dependency tree or VEX would need.

Recorded on 2026-12-28.

*Pickable when:* any time; each slice is independent of the others.

## 21. `affected.package` Conditions Miss CVEs Known Only From a CNA Package URL

A watchlist item matches a CVE whose CNA names the package by its package URL (`cve_cna_affected.package_key`, PLAN.md §9.2). The alert rule condition `affected.package` reads `cve_affected_packages` alone, so it misses such a CVE. In the test corpus, CVE-2026-107832 names `npm/fastify` this way.

The usual cause is a CVE that no GHSA or OSV record covers yet, so the alert is missing or late rather than wrong. A watchlist with the package does not have the gap.

**What to decide first.** `affected.package` and `affected.ecosystem` conditions of one rule hold together on one stored row, and `contains`, `starts_with` and `ends_with` search the name as the feed wrote it. A CNA row has a folded name and an ecosystem in one key, so it can answer `eq` and `in` as it is, and the others only for the folded name.

Recorded on 2026-12-28.

*Pickable when:* any time.

## 22. Version Check: Support Dates for Release Lines

A version on a release line that was out of support when an advisory was published is often cleared because nobody assessed it. Where the advisory says so in its text, the version check is to answer `cannot_evaluate` (`dev/plans/2026-12-29-unassessed-version-lines-design.md`). Advisories without such a sentence need support dates, for example from endoflife.date. The design's section 5 has the measurement, the check of the source, and the open points: which publication date counts, corrected dates, the mapping of package names by hand, and evidence for more products.

Sam decided on 2026-12-29 to leave this out for now. The same data could show that a version is no longer supported, which would also need a field in the API and a place in the UI.

*Pickable when:* the text rule is built, and Sam approves the data source.

## 23. Version Check: CPE Items on Lines That Nobody Assessed

The text rule of `dev/plans/2026-12-29-unassessed-version-lines-design.md` covers packages of the language ecosystems. `/check` by CPE keeps clearing the same versions, such as Django 3.2.25. The design's section 6 has the estimate and the two open points: a CVE's CPE rows often name several products, and the lookup leaves out rows below the lowest version asked.

Sam decided on 2026-12-29 to make this its own pull request.

*Pickable when:* the text rule for packages is merged.
