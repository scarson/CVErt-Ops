# DBSC registration refuses page script

> **Date:** 2026-12-27
> **Branch:** `claude/dbsc-register-script`

## What was built

`POST /api/v1/auth/dbsc/register` answers 400 unless `Sec-Fetch-Mode` is `no-cors` (`internal/api/dbsc.go`). Before this, script injected into the page could read the registration challenge from the `/auth/me` response, register a WebCrypto key it had made, and renew the session from another machine after the page was closed. PLAN.md section 7.1 (Registration) states the rule.

## Key implementation decisions

- **The registration request is checked, and the offer stays on `/auth/me`.** The DBSC work had recorded another option: offer registration only on navigation responses, whose headers script cannot read. A password sign-in in the SPA has no navigation after it, so those sessions would have stayed unbound until the next page load, and serving the SPA's page would have needed a session check. Refusing the script's request closes the same gap without either.
- **Why the check holds in a browser.** Script has to send its proof in `Secure-Session-Response`. The Fetch standard removes such a header from a `no-cors` request, and `Sec-Fetch-Mode` is a header script cannot set. Checked in Chromium 156 against a local server that printed what it received: `fetch` in mode `cors` and `same-origin` and `XMLHttpRequest` sent the header with `Sec-Fetch-Mode` `cors` or `same-origin`. Three ways of making a `no-cors` request with it arrived without it, and mode `navigate` threw.
- **Chrome always sends `no-cors`.** Observed in the prototype (`dev/plans/2026-12-13-dbsc-prototype-results.md`, Q10), and set without a condition in Chromium's `registration_fetcher.cc` (`main`, read 2026-12-27). The DBSC draft leaves the request at Fetch's default mode, which is `no-cors`. If a browser sent another one, its registration would be refused and the session would keep renewing through refresh-token rotation.
- **Registration only.** Script cannot send `Sec-Secure-Session-Id`, which the refresh endpoint requires, and a 400 there would end a session that is already bound.
- **The check follows the refresh cookie.** Only the holder of a valid refresh token can cause its WARN, and the log line leaves out the header's value, which the sender chooses.

## Quality checks

- `TestDBSCRegister_RefusesScriptRequest` failed before the change: the `cors` request registered the key.
- Codex (gpt-6.3-astra) reviewed the commit and found no correctness defect. Its findings on the test's log output and on wording are applied.
- The remaining results are in the pull request.
