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

**Plan review:** ⬜ NOT RUN
**Overall:** Not started. Branch `claude/test-audit-reroute-transport` cut from `origin/dev`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Package and tests | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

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
| Which requests | only those whose URL starts with one base. Others pass to `inner` unchanged, so they can reach the network | only one upstream's scheme and host; others are refused | every request |
| Headers | kept | `apiKey` and `Authorization` removed | kept, `Host` included |
| `Host` | set to the rewrite target | kept | kept |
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
// If serverURL does not parse as an absolute URL, every round trip returns
// that error and sends nothing.
func To(serverURL string) http.RoundTripper
```

Implementation:
- **The type:** unexported, `transport{scheme, host string, err error, next http.RoundTripper}`. `To` parses once and sets `next` to `http.DefaultTransport`.
- **A bad target:** a URL that fails to parse, or has an empty scheme or host, is stored as `err`. Returning an error from `To` would add a check at every one of about 40 call sites, and a test whose transport is broken fails at its first request anyway.
- **`RoundTrip`:** if `err` is set, return it. Otherwise `clone := req.Clone(req.Context())`, set `clone.URL.Scheme` and `clone.URL.Host`, and return `t.next.RoundTrip(clone)`.
  - `req.Clone` deep-copies the URL and headers, so changing the clone's URL leaves the caller's request alone. `Host` is left as it is.

`next` is a field only so that the package's internal test can put a recording transport in its place. That lets the test check, without any network, what host the transport dials.

## Phase 1 — Package and tests

**Execution Status:** ⬜ NOT STARTED

### Task 1.1: Tests first, then the package

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md`

**Files:**
- Create: `internal/testutil/reroute/reroute.go`, with an ABOUTME header
- Create: `internal/testutil/reroute/reroute_test.go`, in package `reroute_test`, through a real `httptest.Server`
- Create: `internal/testutil/reroute/reroute_internal_test.go`, in package `reroute`, using a recording `next`; it needs no network

**External tests,** all parallel:
- **Every request goes to the server.** Requests to `https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0`, `http://www.cisa.gov/feed.json` and `https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip` arrive at one `httptest.Server`. Each keeps its exact path and raw query, and answers 200.
- **Headers are kept.** The request carries `apiKey`, `Authorization` (both under the names adapters use), `User-Agent` and a custom header. The server sees each with the same values, and `r.Host` equals the original host, `services.nvd.nist.gov`.
- **The caller's request is unchanged.** After the round trip, the request's `URL.String()`, `Host` and header values equal copies taken before it.

**Internal tests**, with `next` replaced by a recorder that saves the request it receives, answers 204, and never dials:
- **The original host is never dialled.** For each of the three requests above, the recorder receives a request with the server's scheme and host, and the original's path and query. No request reaches the recorder with the original host.
- **A bad target sends nothing.** For `To("not a url")` and `To("/relative")`, `RoundTrip` returns an error and the recorder is never called.

Write the tests, run them red (undefined `To`), implement, and run them green.

### Task 1.2: Evidence

- **Imports:** `go list -deps ./internal/testutil/reroute` lists no `github.com/scarson/cvert-ops` package other than itself.
- **Breaks,** each turning the named tests red. None needs the network:
  1. the clone's URL is left unchanged, so the transport dials the original host: the internal never-dialled test fails, because the recorder sees `services.nvd.nist.gov`;
  2. the caller's request is changed instead of a clone: the unchanged-request test fails;
  3. `Authorization` is deleted before sending: the headers test fails.
- **Race:** `-race` on the package's tests.
- **Lint:** `golangci-lint run --allow-parallel-runners ./internal/testutil/reroute/...`.

BEFORE marking this phase complete: review the tests against `dev/testing-pitfalls.md`, and run them to green. If an assertion races or flakes, fix the synchronization, never the assertion.

After this group: one review pass from the callers' side. Check that each of the nine copies' call sites can use `reroute.To(srv.URL)` unchanged in behaviour, apart from no longer changing the caller's request. This includes epss's forced `http` scheme, which `To` derives from the server's URL, and the `*url.URL` callers, which pass `srv.URL` instead.
