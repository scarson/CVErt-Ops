# DBSC prototype against Chrome: handoff

Written 2026-12-13 at the end of the session that produced the device-binding design spike, before running the prototype it recommends. Sam asked for the prototype on 2026-12-13.

Authoritative documents (this handoff summarizes and points; it does not replace them):

- `dev/plans/2026-12-13-session-device-binding-design.md`: the design spike. Compares rotation only, DPoP (refresh-only and full) and Device Bound Session Credentials (DBSC); recommends DBSC and no DPoP; sets out the DBSC session design; ends with "Decisions for Sam".
- `dev/plans/2026-12-13-dbsc-prototype-design.md`: what the prototype must establish (14 questions), how, its outputs and guardrails.
- `dev/implementation-log/2026-12-13T2158Z-session-device-binding-design-spike.md`: the spike's findings and review record.
- `dev/deferred-features.md` §14: device binding recorded as deferred, with its unblock condition.

## Headline state (observed 2026-12-13 at 22:16 UTC, work tip `55c2ceed`)

- Worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b` was on branch `claude/dbsc-prototype-design` (created from `origin/dev` at `558e8b3d`), pushed, clean apart from this handoff and a one-line time correction in the prototype design, both committed with this handoff. The worktree's directory name is from the spike; the branch is new.
- PR scarson/CVErt-Ops#306 (the design spike) was merged into `dev` as `558e8b3d`.
- PR scarson/CVErt-Ops#307 (prototype design, deferred-features entry, this handoff) was open, targeting `dev`. PRs into `dev` have no CI. The plan was to merge it right after committing this handoff.
- `dev/prototypes/dbsc/` did not exist: no prototype code had been written.
- Host: TPM 2.0 (AMD firmware TPM 6.33.0.6) present and ready; Chrome 158.0.8127.109; Edge 159.0.4402.55; port 8743 was free on localhost.

## Glossary

- **DBSC:** Device Bound Session Credentials. The server sends `Secure-Session-Registration`; Chrome creates a key in the TPM, posts a signed JWT to the registration path, and receives JSON session instructions naming a short-lived cookie. When that cookie is missing or expired, Chrome holds requests, calls the refresh URL, answers a `Secure-Session-Challenge` with a signed JWT, and the server sets a fresh cookie.
- **Registration / confirmation** (the spike's terms): registration stores the browser's public key; confirmation is the first successful DBSC refresh, which proves the browser installed the session. Only confirmation retires the session's refresh tokens and clears the refresh cookie.
- **`browser_sessions` / `sid`:** the session table and access-token claim the spike adds, because the code has no session identifier today.
- **Bound cookie:** the cookie the DBSC session keeps fresh; in CVErt Ops it would be `access_token`.

## What shipped this session

- Design spike (PR #306): findings that drive the prototype.
  - A non-extractable WebCrypto key in IndexedDB is stored as plain PKCS8 in a Chrome profile (tested on Chrome 158, Windows): a software DPoP key does not resist an infostealer's profile copy. Safari wraps such keys with a Keychain-held key by default (not tested).
  - DBSC coverage: Chrome 147+ Windows, Chrome 149+ macOS, Edge 147+ Windows; origin trials removed in March 2026, so any site can use it; Firefox negative, Safari no position.
  - DBSC needs, in CVErt Ops: a session identifier, confirmation at first refresh, a session-row lock shared by `ConsumeRefreshToken`, the grace and reuse paths and confirmation, and exemptions from `csrfProtect` (Chrome's DBSC requests carry the access cookie without `X-Requested-By`).
  - Chromium rejects termination instructions without a matching `session_identifier`.
  - Three codex review rounds (`gpt-6.3-astra`, codex session `01a26ec8-d7b0-7f20-b5b5-416cffe3d95f`); all findings fixed.
- Prototype design (PR #307), including what Chromium's `net/device_bound_sessions` sources say Chrome accepts, and the `aik_required` registration parameter (TPM attestation, behind the `DeviceBoundSessionsForSingleSignOn` feature) found while reading them.

## In flight

Nothing running. No background jobs, servers or browser sessions were left open. Codex review logs and briefs from the spike are in the session scratchpad (`C:\Users\Sam\AppData\Local\Temp\claude\s\015807163766\scratchpad\`), which is not durable and is not needed.

## Next: the prototype (ready to start)

Follow `dev/plans/2026-12-13-dbsc-prototype-design.md`. In short:

1. Build the standalone Go test site in its own module at `dev/prototypes/dbsc/` (own `go.mod`; `github.com/golang-jwt/jwt/v5` for ES256/RS256; stdlib JWK parsing; in-memory state; logs every DBSC header, cookie, origin header and decoded JWT to a per-run file). Serve on `http://localhost:<free port>`.
2. Drive Chrome 158 through Playwright MCP first; if Chrome does no DBSC under automation, start `chrome.exe --user-data-dir=<scratch>` by hand and record that.
3. Answer the 14 questions in the order the design gives (happy path and tooling first, then failure and lifecycle cases, then `aik_required`, Edge and the same-host profile copy).
4. Write `dev/plans/<run date>-dbsc-prototype-results.md`, correct the design spike's DBSC section where answers change it, add an implementation-log entry, open a PR to `dev` and merge it.
5. Report to Sam: the answers, the corrections, and whether to write the implementation plan.

## Not started, and deferred

- **The DBSC implementation plan.** Pickable when the prototype results are in and Sam has answered the spike's "Decisions for Sam" table (`dev/deferred-features.md` §14).
- **Sam's decisions** in the spike's table (build DBSC or not; retire refresh tokens at confirmation; 401 without revocation for a confirmed session's stale refresh token; 10-minute bound-session access tokens; renewable 7-day lifetime; no `Clear-Site-Data` on cookie-less logout; no waiting for a second engine). Unanswered as of this handoff; the prototype may change some of them.
- **SPA recovery after a failed refresh.** The spike notes that when a refresh fails, the SPA returns the 401 without clearing the signed-in state or navigating to sign-in (`web/src/lib/api/client.ts`, `web/src/stores/auth.ts`); this applies today, independent of DBSC. Not tracked anywhere else; worth a small fix of its own if Sam wants it.

## Seams

- PR #307 and this handoff: if #307 merged, the prototype design is on `dev`; branch the prototype work from `dev`. If still open, merge it first (no CI on `dev` PRs). If closed unmerged, check whether `dev/plans/2026-12-13-dbsc-prototype-design.md` is on `dev` before recreating anything; if absent, recover it from branch `claude/dbsc-prototype-design` or commit `55c2ceed`.
- The spike describes code on `dev` at `4ce2f111` (after PRs #303 and #304). If `dev` has since changed `internal/api/auth.go`, `middleware_auth.go`, `middleware_csrf.go` or `web/src/lib/api/client.ts`, the spike's "What exists today" may be stale; the prototype itself does not depend on CVErt Ops code.
- The prototype's results doc is named for the day it runs, not 2026-12-13, and `dev/deferred-features.md` §14 refers to it by that pattern.

## Operational guardrails from this session

- Never use or modify Sam's own Chrome profile (`%LOCALAPPDATA%\Google\Chrome\User Data`) or Claude in Chrome; use Playwright MCP profiles or a scratch `--user-data-dir`.
- Playwright MCP's Chrome profile directory can be found from the running `chrome.exe` command line (`--user-data-dir`); the spike's key-storage test used `%LOCALAPPDATA%\ms-playwright-mcp\mcp-chrome-2b95bc1` and deleted its probe IndexedDB database afterwards.
- The Bash tool refuses compound commands containing `git`; run git commands alone, and write multi-line scripts or file bodies with the Write tool (global CLAUDE.md).
- `codex exec` reviews: phrase briefs as factual-accuracy or correctness reviews, never adversarial; a round counts only if codex exits 0 and a `## Findings` block follows the last `tokens used`; resume one codex session for later rounds (`codex exec --yolo -m gpt-6.3-astra resume <id> -`).
- Primary sources over memory: Chromium source at `chromium.googlesource.com/.../+/main/<path>?format=TEXT` returns base64; Chrome Platform Status data is at `chromestatus.com/api/v0/features/<id>` (strip the leading `)]}'` line).
- PRs into `dev` have no CI; push, open, and merge instructed work without asking (Sam's standing preference).

## Review of this handoff

- **Round 1, naive fresh agent (3 findings applied):** added the glossary; named the worktree/branch mismatch; spelled out where the prototype code and results go.
- **Round 2, recency bias (2 applied):** added the spike's mid-session findings that shape the prototype (plaintext key, confirmation step, CSRF, `session_identifier`); added the codex session ID.
- **Round 3, seams (2 applied):** resolved PR #307's three outcomes at the item; noted the spike's dependence on `dev` at `4ce2f111`.
- **Round 4, operational guardrails (1 applied):** collected the git, codex and source-reading rules used this session.
- **Round 5, loss-averse (1 applied):** the SPA failed-refresh behaviour was noted only in the spike's prose; listed it as an untracked follow-up.
- **Round 6, browser-test safety (session-specific: the next work drives a real browser with real hardware keys on Sam's machine) (2 applied):** made "never Sam's profile, never Claude in Chrome" the first guardrail; recorded that TPM-held keys from test sessions may persist and that the prototype records what remains.
- **Full pass:** no further material findings.

## Continuation prompt

```
# CVErt Ops: DBSC prototype against Chrome

0. Ground yourself before doing anything else. The state described below was
   observed on 2026-12-13 at 22:16 UTC, except where an entry below says
   otherwise. The world may have moved since; finding that it did is the
   normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - Per repository listed: what is checked out, is the working tree clean,
     what is the tip, is the handed-off commit on a remote, do the named
     branches and worktrees still exist?
   - Per PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Per other live thing listed: still as described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand, or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win: confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here (decisions, rationale, seams, deferral conditions) still stands. State
   having moved usually means work described as pending has already landed;
   that is not a reason to redo it. If it moved in a way this document does
   not account for (unfamiliar commits, a force-push, someone else's work in
   flight), stop and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b  (clone https://github.com/scarson/CVErt-Ops)  branch claude/dbsc-prototype-design  work tip 55c2ceed  — pushed; handoff commit followed
   branch dev on origin                                — at 558e8b3d (PR 306 merge)
   PR     306 in scarson/CVErt-Ops                     — merged as 558e8b3d
   PR     307 in scarson/CVErt-Ops                     — open, target dev, no CI; was about to be merged
   path   dev/prototypes/dbsc/ in the repo             — did not exist (no prototype code yet)
   host   TPM                                          — 2.0, AMD firmware TPM 6.33.0.6, ready
   host   Chrome / Edge                                — 158.0.8127.109 / 159.0.4402.55
   host   localhost port 8743                          — free
   jobs   background jobs, servers, browser sessions   — none running

1. Read docs/handoffs/2026-12-13-dbsc-prototype-handoff.md (state, guardrails,
   seams), then dev/plans/2026-12-13-dbsc-prototype-design.md (the 14
   questions, approach, outputs), and the DBSC and "Decisions for Sam"
   sections of dev/plans/2026-12-13-session-device-binding-design.md.
2. If PR 307 is still open, merge it. If it merged, start from dev. If it was
   closed unmerged, confirm the prototype design is absent from dev before
   recovering it from commit 55c2ceed.
3. Create a branch from dev for the prototype. Build the test site in its own
   Go module at dev/prototypes/dbsc/, as the prototype design describes.
4. Run the 14 questions in the design's order, against Chrome 158 through
   Playwright MCP first, a scratch --user-data-dir Chrome if automation blocks
   DBSC, then Edge. Never use Sam's own Chrome profile or Claude in Chrome.
5. Write dev/plans/<run date>-dbsc-prototype-results.md with each answer and
   its log evidence; correct the design spike where answers change it; add an
   implementation-log entry; open a PR to dev and merge it.
6. Report to Sam: the answers, the corrections to the design, and a
   recommendation on writing the DBSC implementation plan.
```
