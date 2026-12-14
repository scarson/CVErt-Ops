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
- **The Ryuk poll loop** logs such an error and keeps polling, because one transient error mid-poll says nothing about removal. Its check at the deadline fails on one, with a forced removal first so no container is left behind.

`TestContainerAbsent_OnlyNotFoundMeansGone` covers seven cases:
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
