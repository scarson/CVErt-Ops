# Golden tests on testutil's per-feed golden servers

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, the server half of U-feed-4 (SD-57, H-7). Plan: `dev/plans/2026-12-14-golden-tests-on-per-feed-golden-servers-plan.md`. Commit `d354b7ff` on branch `claude/feed-golden-shared-servers`.

## What was built

The `nvd`, `mitre`, `redhat` and `msrc` golden tests, and the NVD seeding of the `epss` golden test, build their fixture server with testutil's `New<Feed>GoldenServer` (PR #446), the servers `SeedCorpus` uses, and call `CheckAtCleanup(t)`, in place of their own handlers. Each test keeps its own adapter, `Fetch` call and assertions; no fixture file changed. The shared servers answer only the adapter's real path and refuse a request carrying `apiKey` or `Authorization`; no golden test made a refused request. 207 lines removed, 26 added. No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\` (`*gs-*`).

- Case sets: `diff-cases` SAME for `nvd` (8), `mitre` (6), `redhat` (2), `msrc` (1), `epss` (`TestApply_GoldenFiles`).
- Break tests, each restored with `git checkout --`: a wrong fixture answer per package (an asserted NVD CVE ID changed, an empty Red Hat list, an empty MSRC `changes.csv`, an empty MITRE archive) fails the golden test on its assertions; no NVD page fails the NVD and EPSS golden tests, and no MSRC CSAF file fails the MSRC golden test, at the constructor ("NVD golden server: ... no .json pages", "MSRC golden server: ... no CSAF files"), not as a skip.
- `--race --count 3`: PASS for the five sets.
- Astra review (turn 20): no correctness findings. Note: The shared constructors find the fixtures from the repository root, which testutil derives from `runtime.Caller` (`internal/testutil/seedcorpus.go:119-121`, `goldenfeedserver.go:98-100`); the golden tests used package-relative `testdata` paths before. Under `go test -trimpath` that root is module-relative and the lookup could fail. Neither CI nor the campaign runs tests with `-trimpath` (the Dockerfile uses it for the binary build only), and `SeedCorpus` already works this way; passed to the orchestrator for the infra session, which owns testutil.
- `golangci-lint run --allow-parallel-runners` on the five packages: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
