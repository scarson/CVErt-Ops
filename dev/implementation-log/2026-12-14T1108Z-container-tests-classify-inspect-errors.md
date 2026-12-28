# testutil container tests classify inspection errors

**Date:** 2026-12-14
**Branch:** `claude/test-audit-container-test-errors`
**Context:** test-suite audit of 2026-12-14, infra area, finding INFRA-26 (`dev/test-suite-audits/2026-12-14/inventory-internal-testutil.md` section 6, a cannot-fail defect).

## What changed

Before, `TestRyuk_ReapsOrphanedContainers` (`ryuk_test.go`) and `TestRemoveOrphanedContainers` (`owner_test.go`, through `containerExists`) read any `ContainerInspect` error as "the container is gone". A transient daemon error therefore passed both removal assertions without the container having been removed.

`containerAbsent` (`owner_test.go`) now classifies the error:
- no error means the container is present;
- an error that `cerrdefs.IsNotFound` classifies means it is gone;
- any other error is returned.

`export_test.go` exposes it as `ContainerAbsent` to `ryuk_test.go`, which is in package `testutil_test` but built into the same test binary.

How each test uses it:
- **`containerExists`** fails the test on an unclassified error.
- **The Ryuk poll loop** logs such an error and keeps polling, because one transient error mid-poll says nothing about removal. Its check at the deadline fails on one. Before failing it tries a forced removal; when the daemon is unreachable that removal usually fails too, and the failure message then says the container may still exist.

`TestContainerAbsent_OnlyNotFoundMeansGone` has six table cases (seven reported cases with the parent test):
- success;
- the daemon's own not-found error, from inspecting a nonexistent container;
- a wrapped `ErrNotFound`;
- a transient error;
- `context.DeadlineExceeded`;
- `ErrConflict`.

## Quality checks

- **Red first:** with `containerAbsent` written as the old rule (any error means gone), the transient, deadline and conflict cases failed: 7 cases, 3 pass, 4 fail (`20261214T110553Z-infra-u9-red.jsonl`). The runner labelled that run ENV_FAIL because the fake error text read "error during connect", which matches its Docker-outage pattern. The text is now "temporary daemon failure during inspect".
- **Green:** the classifier test plus both container tests, 9 cases, all pass in 21.15 s (`20261214T110640Z-infra-u9-green.jsonl`).
- **No direct test of the wiring:** nothing checks the call sites themselves. The daemon calls cannot be faked without a seam, and the wiring is one call at each site.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- INFRA-12, making the two container tests parallel, is the next unit and is not part of this change.

## PR review round 1

Astra (`codex-collab` session `cvert-testaudit-infra`, turn 29) gave the verdict "Mergeable for INFRA-26" and raised four points. All are applied in the follow-up commit.

- **The Ryuk test could inspect the wrong daemon.** The helper creates its container through testcontainers, which resolves `tc.host` before `DOCKER_HOST`. The parent used `client.New(client.FromEnv)`, which reads only the environment, so on a host where the two differ the parent would get a genuine not-found from the other daemon and pass. The parent now uses `testcontainers.NewDockerClientWithOpts`.
- **Daemon calls had no bound.** The moby client sets no request timeout. Each inspection now has 10 s, and the forced removal gets a fresh 30 s context. A removal failure other than not-found is added to the failure message.
- **A redundant assertion.** `errors.Is` already compares nil arguments with `==`, so the second disjunct is gone.
- **The case count.** The table has six cases, seven with the parent test.

`inspect` returns the client package's `ContainerInspectResult`, so `github.com/moby/moby/api` stays an indirect requirement in `go.mod`.

Not done: the stronger proof Astra suggested, that the parent sees the container before the helper exits. The helper prints the ID and exits at once, and holding it open would change what the test simulates, a crash.

The three tests pass again, 9 cases in 17.90 s (`20261214T111115Z-infra-u9-r1.jsonl`).
