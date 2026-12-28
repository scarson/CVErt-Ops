# Test-suite audit: PRs #474 and #476 merged; a correction the orchestrator withdrew

**Date:** 2026-12-14, 21:14 UTC. **Commit:** documents only.

- `FINDINGS.md` section 4: PR #474 (two `internal/feed` User-Agent tests on their own server's transport) merged at 21:04 UTC as `8fcab085`; PR #476 (a lint rule against hand-made default-logger swaps in test files) merged at 21:13 UTC as `0346b891`.
- `FINDINGS.md` section 7: `UserAgentTransport.RoundTrip` changes the caller's request; being fixed in a separate PR by the `store-data` session.
- `DECISIONS.md` D16 and a new record, "Instructions Sam gave to child sessions directly": Sam approved the lint rule in the `infra` session himself and told that session to land it. The orchestrator had not seen those messages, called the PR's "Approved by Sam" false and asked for a correction; it withdrew that when the session quoted Sam's words. The rule from now on: ask a child for Sam's words and record them.
- `DECISIONS.md` D15: a lint rule for `http.DefaultClient` and `http.DefaultTransport` in test files would have 31 findings in 19 files today and is not proposed.

Full suite: not run since `36c52358`.
