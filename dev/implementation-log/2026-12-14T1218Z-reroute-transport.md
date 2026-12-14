# Reroute transport leaf package

**Date:** 2026-12-14
**Branch:** `claude/test-audit-reroute-transport`
**Context:** test-suite audit of 2026-12-14, infra area. The orchestrator assigned this helper unit for `store-data`, covering inventory items SD-56, SD-43 and H-5. The plan is `dev/plans/2026-12-14-reroute-transport-plan.md`, reviewed in two rounds.

## What was built

`internal/testutil/reroute` exports `To(serverURL string) http.RoundTripper`. The transport sends every request, whatever its host, to the server at `serverURL`. It keeps the path, query, every header and `Host`, and works on a clone of the request. It replaces nine copies of `redirectTransport`, eight in feed adapters' in-package tests and one in an ingest test, with 54 construction sites. `store-data` converts them.

The package imports only the standard library. `internal/testutil` imports the adapters through `seedcorpus.go`, so an adapter's in-package test could not import it without a cycle.

## Decisions and gotchas

- **A bad target fails every round trip.** A target that does not parse, or has no scheme or no host, makes every round trip return an error. It sends nothing and closes the request body, since a `RoundTripper` must close the body even on error. Returning the error from `To` instead would have put a check at all 54 sites.
- **The original `Host` is kept, as in all nine copies.**
- **Seven of the nine copies changed the caller's request,** which `http.RoundTripper`'s contract forbids. The shared transport clones it.
- **No test can reach a real upstream.** The external tests use a second loopback server as the "original" and require it to receive nothing. Real upstream hostnames appear only in the internal test, where a recorder replaces the transport's next hop. That instance is built through `To` and type-asserted to `*transport`, so nothing is ever dialled, even under the URL-rewrite break.

## Quality checks

- **Package tests:** 12 cases, all passing under `-race`, in 1.52 s (`20261214T121702Z-infra-u11-green.jsonl`). The package needs no database, so it ran whole.
- **Dependencies:** `go list -deps`, and `-deps -test`, list no non-standard package besides `reroute` itself.
- **Breaks,** none needing the network:
  1. **The clone's URL is not rewritten:** only the internal never-dialled test ran, and all four cases fail. The recorder saw `services.nvd.nist.gov`, `www.cisa.gov` and `github.com` (`20261214T121719Z-infra-u11-break1.jsonl`).
  2. **The caller's request is changed instead of a clone:** the unchanged-request test fails (`20261214T121721Z-infra-u11-break2.jsonl`).
  3. **`Authorization` is dropped:** the headers test fails (`20261214T121723Z-infra-u11-break3.jsonl`).
- `golangci-lint run ./internal/testutil/reroute/...`: 0 issues.

## PR review round 1

Astra (`codex-collab` session `cvert-testaudit-infra`, turn 36) gave the verdict "Mergeable", with one should-fix point and one nit, both applied:
- **The headers test missed an `apiKey` regression.** It built `apiKey` under its non-canonical map key, but the NVD adapter uses `Header.Set`, which stores `Apikey`. A transport calling `Header.Del("apiKey")` would have removed the adapter's key while the test's survived. The test now builds its headers with `Set` and `Add`.
  - **Break 4:** with `clone.Header.Del("apiKey")` added, the test fails, "target received Apikey []" (`20261214T121929Z-infra-u11-break4.jsonl`).
- **The expected and actual header values shared storage.** `maps.Copy` let the request and the expected values share slices. The request now gets `want.Clone()`.

All 12 cases pass under `-race` (`20261214T121931Z-infra-u11-r1.jsonl`). Lint reports 0 issues.
