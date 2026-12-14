# DBSC prototype test site

A throwaway site for observing Chrome's Device Bound Session Credentials (DBSC) on this host. **It is not CVErt Ops code** and nothing in the main module imports it. It is its own Go module, so `go build ./...`, `go test ./...` and `golangci-lint run` at the repository root do not include it.

What it was built to answer, and what it found: `dev/plans/2026-12-13-dbsc-prototype-design.md` (the questions and approach) and `dev/plans/2026-12-13-dbsc-prototype-results.md` (the answers, with log evidence).

## What it does

It models the session rules of the device-binding design spike (`dev/plans/2026-12-13-session-device-binding-design.md`, DBSC section):

- `POST /auth/signin` (and `GET /auth/signin-redirect`, which answers 302) creates a session, sets an `access_token` cookie (60 seconds by default) and a `refresh_token` cookie on `/auth`.
- `GET /api/me` offers `Secure-Session-Registration` to a session that has no key yet.
- Sign-in ends the session named by the access cookie it receives (switch `signin_ends_prior`), so an older session's in-flight refresh is terminated instead of overwriting the new cookie.
- `POST /dbsc/register` finds its session from the proof's `authorization` claim (switch `reg_lookup`; `cookie` reproduces the failure where a concurrent refresh has replaced the cookie), verifies the proof (ES256 or RS256, the key from the proof's `jwk` header) and stores the key. Registration does not retire the refresh token.
- `POST /dbsc/refresh` answers 403 with a one-time `Secure-Session-Challenge`, then verifies the signed proof. The first success confirms the session: it deletes the refresh tokens and clears the refresh cookie. Every success issues a new access cookie, except under the `refresh=csd` switch, which answers an empty 200 with `Clear-Site-Data` and checks nothing.
- `POST /auth/refresh` is the unbound refresh-token path; a confirmed session refuses it.
- `POST /auth/logout` ends the session. `POST /api/csd` only sends `Clear-Site-Data: "cookies"`.
- `/admin/set?<switch>=<value>` makes the server misbehave on purpose (malformed instructions, termination, 5xx, 429, timeouts, delays, `Clear-Site-Data`); the switches and their defaults are the `defaults` map in `main.go`. `/admin/state` shows the sessions and `/admin/reset` clears everything.

Every request except `/` (the test page) and the favicon is logged as one JSON line in `runs/<UTC start time>.jsonl` (ignored by git), written when the handler returns: the request headers, the response headers the handler set, the decoded proof JWT, and the server's notes. Timestamps are local time. The page posts what it saw to `/client-log`, so the log also shows the page's view, including navigations that are not logged themselves.

## Running it

Chrome processes DBSC headers only on responses that came over TLS with a valid certificate (`URLRequestHttpJob::ProcessDeviceBoundSessionsHeader` returns early otherwise), so plain `http://localhost` does not work. The site serves HTTPS with a self-signed `localhost` certificate it creates in `runs/`, and prints the certificate's SPKI hash at start. Start a scratch Chrome profile that accepts that certificate as valid, without touching the system trust store:

```powershell
go build -o $env:TEMP\dbsc-proto.exe .
& $env:TEMP\dbsc-proto.exe -port 8743 -logdir runs
```

```powershell
& 'C:\Program Files\Google\Chrome\Application\chrome.exe' --user-data-dir=<scratch dir> --ignore-certificate-errors-spki-list=<spki from the start line> --remote-debugging-port=9333 --no-first-run https://localhost:8743/?auto=signin
```

Never point `--user-data-dir` at a real profile. `--ignore-certificate-errors-spki-list` is honoured only together with `--user-data-dir`. Add `--headless` (and start the process hidden) to keep windows off the screen: headless Chrome 158 registered and refreshed with ES256 like a visible window, with the same proof format and similar timings (its one RS256 registration request was refused by the server, so headless RS256 is unconfirmed). Edge works the same way with `msedge.exe`.

Drive it through the DevTools endpoint: `PUT http://127.0.0.1:9333/json/new?<url>` opens a tab (put only one query parameter in `<url>`, because `&` ends the outer query). Chrome's own DBSC events, including why a registration or refresh failed and why a session was deleted, come from the CDP commands `Network.enable` and `Network.enableDeviceBoundSessions` and the events `Network.deviceBoundSessionsAdded` and `Network.deviceBoundSessionEventOccurred`.

The page signs in with `?auto=signin` and polls `/api/data` with `?poll=<seconds>`; any other query just loads the page, which is an in-scope navigation. To read a run:

```powershell
& $env:TEMP\dbsc-proto.exe -summarize runs\<file>.jsonl -since 22:30:00
```
