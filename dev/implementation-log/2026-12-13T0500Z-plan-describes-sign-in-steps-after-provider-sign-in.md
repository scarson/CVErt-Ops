# PLAN.md describes sign-in steps after provider sign-in

## What changed

- PLAN.md §7.2 replaces the open item "callbacks issue full tokens without MFA" with the built behaviour: after GitHub, Google or OIDC sign-in, the callback applies the steps password sign-in applies, redirects to `/login?continue=1` when steps remain, refuses a disabled account with `/login?error=account_disabled`, and builds redirect URLs from `FRONTEND_URL` (`/` or an absolute origin; no subpath hosting). Org SSO applies the app's MFA.
- §7.4 "Sign-in flow" covers provider sign-in, the step order, `GET /api/v1/auth/sign-in-state`, and the refusal of a pending token after a `token_version` change or account disable on every endpoint that accepts it. "Remember this device" records the `/api/v1/auth` cookie path. The §7.4 open item about federated MFA is removed.
- §18 "Open work" no longer lists "federated sign-in skips MFA".
- Appendix B lists `GET /api/v1/auth/sign-in-state` and says the three callbacks redirect.

## Decisions

- The design for this work is `dev/plans/2026-12-12-security-gaps-design.md`, section 1 (MFA for federated sign-in). PLAN.md states the behaviour; the design keeps the reasoning.

## Checks

Docs only; no tests run for this commit.
