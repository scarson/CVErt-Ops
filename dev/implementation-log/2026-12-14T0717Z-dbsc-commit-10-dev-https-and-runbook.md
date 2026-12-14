# DBSC commit 10: HTTPS for local development and the DBSC test runbook

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 12 (the execution table's commit 10).

## What was built

- **`scripts/dev-tls-cert.sh`.** The script uses `set -euo pipefail`, and running it again changes nothing.
  - With `openssl` it writes a self-signed certificate for `localhost` and `127.0.0.1` (SAN, valid 30 days) and its key to `.dev-tls/`. `.dev-tls/` is ignored by git.
  - It prints the certificate's SPKI pin (base64 SHA-256), for Chrome's `--ignore-certificate-errors-spki-list`.
  - Only the pin goes to stdout, so `PIN=$(bash scripts/dev-tls-cert.sh)` captures it. Messages go to stderr.
  - An existing certificate is reused unless it expires within a day.
  - In Git Bash, `MSYS_NO_PATHCONV=1` on the `openssl req` call stops MSYS path conversion from rewriting `-subj "/CN=localhost"`.
- **`web/vite.config.ts`.** The dev server serves HTTPS when both `VITE_DEV_HTTPS_CERT` and `VITE_DEV_HTTPS_KEY` are set, and throws when only one is. The `/api` proxy to `http://localhost:8080` is unchanged, so the browser sees the single origin `https://localhost:5173`.
- **`docs/development/dbsc-local-testing.md`.** This is the runbook:
  - setup: certificate, backend with `COOKIE_SECURE` and `EXTERNAL_URL`, Vite over HTTPS, a scratch Chrome profile, and headless sign-in through the DevTools protocol;
  - inspection: DevTools protocol events, the server log, metrics and security events;
  - the exchange as this implementation sends it on the wire: offer, registration, challenge, refresh, renewal and termination;
  - timing, rate limits, a status-code table, troubleshooting, and the Go test helpers.
- **CLAUDE.md, "Dev Startup".** One line points at the runbook.

## Checks

- V10:
  - The script ran twice. Both runs exited 0 and printed the same pin. The certificate's SAN is `DNS:localhost, IP:127.0.0.1`.
  - `npm run type-check` and `npm run lint` (in `web/`) are clean. The lint's `--fix` changed no file.
- A read-only check compared every claim in the runbook with the code and found one false claim and six imprecise ones. All were corrected before this commit:
  - **The false claim:** a startup config summary. The real place to read `cookie_secure` and `dbsc_enabled` is `GET /api/v1/admin/config`.
  - The `/auth/me` offer failure logs a warning, not an error.
  - A registration for a disabled or stale user ends the session (`user_state`).
  - The full 500 cases.
  - At most five unused refresh challenges per session.
  - The offer requires a live session, and the lapse is "at least 20 minutes".
  - Refusals without a log line include a request that is not same-origin and an ended session.
