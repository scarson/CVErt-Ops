# 2026-12-14 21:05Z — UserAgentTransport sets the agent on a copy of the request

**Plan:** `dev/plans/2026-12-14-feed-ua-transport-clone-request-plan.md`.

**What was built.**
- When the caller's request has no `User-Agent`, `feed.UserAgentTransport.RoundTrip` (`internal/feed/util.go`) now sets the agent on a shallow copy of the request. The copy is made with `req.WithContext(req.Context())` and gets its own header map from `req.Header.Clone()`. A request that already has an agent is passed on unchanged.
- `TestUserAgentTransport_LeavesCallersRequestUnchanged` checks that the server sees the agent and the caller's request does not. It failed before the fix.
- `TestUserAgentTransport_KeepsCallersTrailerMap` checks, through a capturing base transport, that the forwarded request shares the caller's `Trailer` map. It failed against `req.Clone`.

**Why.**
- `net/http.RoundTripper`'s contract says a round tripper should not modify the request (`net/http/client.go:130-134`). PR #474 recorded the mutation as a discovery, and Sam approved fixing it.

**Decisions.**
- **A shallow copy, not `req.Clone`.** The first commit used `Clone`. Astra review turn 024 found that `Clone` deep-copies `Trailer`, so trailer values a caller fills in while the body is read would not reach the forwarded request. The shallow copy shares `Body`, `GetBody` and `Trailer`, and copies only the header map that `RoundTrip` changes.
- **The copy is made only when the header is missing.** A request that already has an agent costs nothing extra.
- **What goes on the wire is unchanged.** All nine feed adapters reach this transport through `feed.WrapClientWithUA`, they all send bodyless GETs, and no production code reads `User-Agent` back from a request.

**Quality checks.**
- The `internal/feed` package root passes under `-race -count 3`: 87 cases, the 85 before plus the two new tests. `diff-cases` shows nothing removed and nothing with a changed status.
- A break that drops the header-map clone turns both new tests red. It was restored with `git checkout --`.
- `internal/feed/generic`'s `TestCSAFWalk_SendsProjectUserAgent` (a direct request) and `TestCSAFWalk_RedirectToAnotherHostRefused` (a refused redirect) pass under `-race`.
- `golangci-lint` is clean.
- Astra turn 025 found no production issues. Its two test nits are applied: the trailer test sends a chunked body (`ContentLength = -1`), and its capturing transport closes the request body. The test still fails against `req.Clone`.
