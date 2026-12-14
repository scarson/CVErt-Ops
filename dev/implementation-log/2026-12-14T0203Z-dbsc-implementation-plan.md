# DBSC implementation plan

**Date:** 2026-12-14 (UTC); the plan carries the local date 2026-12-13.
**Branch:** `claude/dbsc-implementation-plan`, from `origin/dev` at `d61eb363`.

## What was built

`dev/plans/2026-12-13-dbsc-implementation-plan.md`: a 14-task plan to implement Device Bound Session Credentials (DBSC). It implements the DBSC section of the design spike (`dev/plans/2026-12-13-session-device-binding-design.md`) with the corrections from the prototype run (`dev/plans/2026-12-13-dbsc-prototype-results.md`). No production code.

The plan adds a `browser_sessions` table and a `sid` claim in the access token, and puts the whole refresh decision in one transaction under the session-row lock (`RefreshBrowserSession`, replacing `ConsumeRefreshToken`). It adds a registration offer on `/auth/me`, a registration endpoint and a DBSC refresh endpoint with single-use challenges stored as hashes. The first DBSC refresh confirms the session, which retires its refresh tokens. A sign-in ends the session its access cookie names. Logout ends its session before it responds. A refresh by an older session carrying a newer session's cookie ends the older one. The plan also adds HTTPS for local development and an observation run in Chrome and Edge.

## Key decisions made in the plan

- It assumes the spike's recommended answers to "Decisions for Sam", which Sam had not recorded: 10-minute access tokens for bound sessions, refresh tokens retired at confirmation, 401 with a security event for a closed session's refresh token.
- A provider sign-in ends the earlier session at its start route, not only at the callback, so the design does not depend on which initiator Chrome gives a provider's callback. The cost: abandoning a provider sign-in while signed in signs the user out.
- DBSC is active only when `COOKIE_SECURE` and a new `DBSC_ENABLED` (default true) are both true. Turning `DBSC_ENABLED` off stops new registrations only.
- Registration finds its session from the challenge, never the cookie, and sends no `authorization` parameter.
- Migration 000072 deletes existing refresh tokens. That signs every user out once; there is no backward compatibility, because the project has no users other than dev testers.
- Two intended changes in behaviour: a failed `token_version` increment on detected reuse now answers 500, where it used to answer 401 with an event; and a logged-out token presented later now gets 401 with an event, where it used to be treated as theft and revoke every session.

## Gotchas found while planning

- Chromium 158 defaults `scope.origin` to the registration request's origin and a scope specification's `domain` to `*` (`session_json_utils.cc`), so the instructions can leave both out and keep working behind Caddy or the Vite proxy.
- `allowed_refresh_initiators` entries are host patterns matched against the initiator's host (`session.cc`, `AllowedToInitiateRefresh`). The plan does not use them.
- In this repo, `go test ./internal/api -run '...' ./internal/store` does not test `./internal/store`: the first flag ends the package list.
- `testutil.WaitForLockWait` returns once any matching statement is waiting, so it cannot show that a second waiter has arrived.
- A filter written in a Markdown table with escaped pipes (`\|`) matches no tests when copied literally, and the run still exits 0.

## Review

The author made one pass (7 findings). Codex `gpt-6.3-astra` then ran three rounds in one session, `01a27235-b825-7c91-ba63-1025b2373042` (25, then 24, then 9 findings), and every finding was applied. None disputed the design. Each round's findings clustered in text the previous round's fixes had added. The plan's "Plan review record" names the parts the implementation's code reviews should check hardest.

## Quality checks

Documentation only. No code changed, so no tests were run.
