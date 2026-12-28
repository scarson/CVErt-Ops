# Reroute transport Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** One shared HTTP transport for tests, in a leaf package that imports nothing from this repository. It sends every request to one local server and keeps the request's headers, so that the eight in-package feed adapter tests and one ingest test can drop their copies of `redirectTransport`.

**Architecture:** Package `internal/testutil/reroute` holds `To(serverURL string) http.RoundTripper`. Its round trip clones the request, points the clone's URL scheme and host at the server, keeps the path, query, every header and `Host`, and sends the clone through `http.DefaultTransport`. The package imports only the standard library, so an adapter's in-package test can import it. `internal/testutil` imports the adapters through `seedcorpus.go`, so such a test cannot import `testutil` itself without an import cycle.

**Tech Stack:** Go 1.27.5, standard library only.

**Context:**
- **Source:** test-suite audit of 2026-12-14, infra area. The orchestrator assigned this helper unit for `store-data` (PR #436 follow-ups), covering inventory items SD-56, SD-43 and H-5.
- **Out of scope:** converting the nine callers, which `store-data` does.

---
## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.

## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, gpt-6.3-astra, `codex-collab` session `cvert-testaudit-infra` turns 34 and 35). Round 1 raised 2 blocking findings, 3 should-fix and 2 nits, all applied: the body closed on a bad target, no real upstream in any test that could dial, the helper comparison, distinct bad targets, a recorder built through `To`, the 54 construction sites, and a standard-library-only check. Round 2: all resolved, verdict "Ready to execute"; its two nits, the GoDoc wording and the `*transport` assertion, are applied.
**Overall:** Shipped: PR #447 merged at `d51eb130` on 2026-12-14T14:45Z with every CI job passing; phase 1's work commit is `fdfa1e93`. Branch `claude/test-audit-reroute-transport` cut from `origin/dev`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Package and tests | ✅ Shipped | `fdfa1e93` (merge `d51eb130`) | 12 cases green under race; stdlib-only deps; 3 breaks red |

### Deviations
- _None yet._

### Discoveries
- After merge, `TestTo_LeavesTheCallersRequestUnchanged` failed once in CI under `-race` (run 49323739890, job 151773770567, 15:42Z), with "transport connection broken: http: CloseIdleConnections called". The cause, read in the Go 1.27.5 source, is that for a bodyless response `readLoop` pools the connection before handing over the response, so a concurrent `httptest.Server.Close`, which calls `CloseIdleConnections` on the shared `http.DefaultTransport`, can close it in flight. The investigation and the proposed fix (`To` forwarding through a private clone of the default transport) are in `docs/handoffs/2026-12-14-test-audit-infra-handoff-2.md`.

## The nine copies today

The copies were read on 2026-12-14. Each test file defines its own type named `redirectTransport`:

| File | Clones the request | Target | Inner transport |
|---|---|---|---|
| `internal/feed/epss/adapter_test.go:552` | yes | string; the scheme is forced to `http`, and the host is the target with a `http://` prefix trimmed | `http.DefaultTransport`, hard-coded |
| `internal/feed/ghsa/adapter_test.go:985` | **no**, it changes the caller's request | `*url.URL` | a field; every caller passes `http.DefaultTransport` |
| `internal/feed/kev/adapter_test.go:1102` | **no** | string, parsed on every call, parse error ignored | field, always `http.DefaultTransport` |
| `internal/feed/mitre/adapter_test.go:1090` | **no** | `*url.URL` | field, always `http.DefaultTransport` |
| `internal/feed/msrc/adapter_test.go:27` | yes | string, parse error ignored | field, always `http.DefaultTransport` |
| `internal/feed/nvd/adapter_test.go:1248` | **no** | string, parse error ignored | field, always `http.DefaultTransport` |
| `internal/feed/osv/adapter_test.go:776` | **no** | `*url.URL` | field, always `http.DefaultTransport` |
| `internal/feed/redhat/adapter_test.go:670` | **no** | string, parse error ignored | field, always `http.DefaultTransport` |
| `internal/ingest/handler_archive_test.go:26` | **no** | `*url.URL` | `http.DefaultTransport`, hard-coded |

What all nine share:
- they send every request to the one server, whatever its host;
- they keep the path, query and every header, and leave `req.Host`, the `Host` header, as the original upstream's;
- no test reads `r.Host`.

`internal/feed/ghsa/adapter_test.go:1261-1294` (`TestFetch_TokenAuthHeaderSet`) asserts that the adapter's `Authorization` header arrives. Several other tests depend on headers in the same way.

Seven copies change the caller's request, which `http.RoundTripper`'s contract forbids. A retry or a redirect in `http.Client` could then see the rewritten URL. The shared transport clones.

## Why it is not one of the existing helpers

| | `testutil.NewURLRewriteTransport` | `testutil.NewFixtureClient` | `reroute.To` |
|---|---|---|---|
| Which requests | only those whose URL starts with one base. Others pass to `inner` unchanged, so they can reach the network | a URL starting with one upstream's base is rewritten to the fixture server; then only the fixture server's scheme and host are sent, including a request already addressed to it, and others are refused | every request |
| Headers | kept | `apiKey` and `Authorization` removed | kept, `Host` included |
| `Host` | set to the rewrite target | set to the fixture server (its inner `NewURLRewriteTransport` sets it) | kept |
| Package | `internal/testutil`, which imports the adapters | `internal/testutil` | `internal/testutil/reroute`, standard library only |

An adapter's in-package test cannot import `internal/testutil`: `testutil` imports the adapters through `seedcorpus.go`, which would close a cycle. `NewFixtureClient` also strips the credential headers that tests such as GHSA's `TestFetch_TokenAuthHeaderSet` assert on. `NewURLRewriteTransport` passes unmatched hosts to the network, and these tests send every request to one server. So neither existing helper fits.

The package sits under `internal/testutil/` because it is test support. It does not import `testutil`.

## Design

```go
// Package reroute sends every HTTP request to one local test server.
package reroute

// To returns a transport that sends every request to the server at serverURL,
// an httptest.Server's URL, whatever host the request names. The path, query
// and every header are kept, and so is the Host header, which still names the
// original upstream. It works on a copy: the caller's request is unchanged.
// If serverURL does not parse, or has no scheme or no host, every round trip returns
// that error and sends nothing.
func To(serverURL string) http.RoundTripper
```

Implementation:
- **The type:** unexported, `transport{scheme, host string, err error, next http.RoundTripper}`. `To` parses once, sets `next` to `http.DefaultTransport`, and returns a `*transport` as the `http.RoundTripper`. The internal test type-asserts the result to `*transport` and replaces `next` before the first use.
- **A bad target:** a URL that fails to parse, or has an empty scheme or host, is stored as `err`. Returning an error from `To` would add a check at every one of the 54 construction sites, and a test whose transport is broken fails at its first request anyway.
- **`RoundTrip`:** if `err` is set, close `req.Body` when it is non-nil, because `http.RoundTripper` must close the body even on error, and return `err` without sending anything. Otherwise `clone := req.Clone(req.Context())`, set `clone.URL.Scheme` and `clone.URL.Host`, and return `t.next.RoundTrip(clone)`, which closes the body itself. `Clone` shares the body, so the clone is not closed separately.
  - `req.Clone` deep-copies the URL and headers, so changing the clone's URL leaves the caller's request alone. `Host` is left as it is.

`next` is a field only so that the package's internal test can put a recording transport in its place. That lets the test check, without any network, what host the transport dials.

## Phase 1 — Package and tests

**Execution Status:** ✅ SHIPPED at `fdfa1e93` on 2026-12-14 (PR #447 merged at `d51eb130`)

### Task 1.1: Tests first, then the package

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md`

**Files:**
- Create: `internal/testutil/reroute/reroute.go`, with an ABOUTME header
- Create: `internal/testutil/reroute/reroute_test.go`, in package `reroute_test`, through a real `httptest.Server`
- Create: `internal/testutil/reroute/reroute_internal_test.go`, in package `reroute`, using a recording `next`; it needs no network

**External tests,** all parallel:
- **Every request goes to the server, never to the original.** A second loopback `httptest.Server` stands for the original upstream, and requests name it with a path and query (`/rest/json/cves/2.0?startIndex=0`, and a second path). They arrive at the target server with their exact path and raw query, answer 200, and the original server receives 0 requests. Real upstream hostnames are used only in the internal test, which dials nothing, so a broken rewrite cannot send anything to the network.
- **Headers are kept.** A request to the original server carries `apiKey`, `Authorization` (both under the names adapters use), `User-Agent` and a custom header. The target server sees each with the same values, and `r.Host` equals the original server's host. The original server receives 0 requests.
- **The caller's request is unchanged.** It is addressed to the original server. After the round trip, its `URL.String()`, `Host` and header values equal copies taken before it.

**Internal tests**, each building its transport with `To(server URL)`, never as a struct literal, then replacing `next` on that one instance with a recorder. The recorder saves each request it receives, answers 204, and never dials. `http.DefaultTransport` is never replaced.
- **The original host is never dialled.** The originals are `https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0`, `http://www.cisa.gov/feed.json`, `https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip`, and a request whose `Host` was set separately (`req.Host = "other.example"`). For each, the recorder receives exactly one request with the target's scheme and host and the original's path and raw query, and the separately set `Host` is kept.
- **A bad target sends nothing and closes the body.** The targets are `"http://[::1"` (a parse error), `"http:///path"` (no host) and `"//127.0.0.1:1234"` (no scheme). For each, `RoundTrip` returns a non-nil error, the recorder is never called, and a tracking `io.ReadCloser` body has been closed.

Write the tests, run them red (undefined `To`), implement, and run them green.

### Task 1.2: Evidence

- **Imports:** `go list -deps ./internal/testutil/reroute` lists only standard-library packages besides `reroute` itself, which also rules out a third-party import.
- **Breaks,** each turning the named tests red. None needs the network:
  1. the clone's URL is left unchanged, so the transport dials the original host. This break runs only the internal never-dialled test, which dials nothing; it fails because the recorder sees `services.nvd.nist.gov`. The external tests are not run under this break.
  2. the caller's request is changed instead of a clone: the unchanged-request test fails;
  3. `Authorization` is deleted before sending: the headers test fails.
- **Race:** `-race` on the package's tests.
- **Lint:** `golangci-lint run --allow-parallel-runners ./internal/testutil/reroute/...`.

BEFORE marking this phase complete: review the tests against `dev/testing-pitfalls.md`, and run them to green. If an assertion races or flakes, fix the synchronization, never the assertion.

After this group: one review pass from the callers' side. Check that each of the nine copies' call sites can use `reroute.To(srv.URL)` unchanged in behaviour, apart from no longer changing the caller's request. This includes epss's forced `http` scheme, which `To` derives from the server's URL, and the `*url.URL` callers, which pass `srv.URL` instead.
