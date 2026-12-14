# SeedCorpus and GoldenPatch run in parallel tests

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-seedcorpus-parallel`
> **Plan:** `dev/plans/2026-12-14-seedcorpus-without-setenv.md` (test-suite audit, fix unit 1, findings INFRA-2 and INFRA-15)

## What was built

| Change | File | Description |
|---|---|---|
| No `t.Setenv` | `internal/testutil/seedcorpus.go` | `fetchNVDGolden` no longer sets `NVD_API_KEY`. The golden fetch makes one request, so the faster limiter the key selected never waited; the `t.Setenv` only made every `SeedCorpus` caller and every NVD `GoldenPatch` caller serial |
| `fixtureTransport` | `internal/testutil/seedcorpus.go` | the inner transport of all eight fixture clients: removes the `apiKey` header and refuses any host but loopback |
| Parallel-caller test | `internal/testutil/seedcorpus_test.go` | `TestSeedCorpus_ParallelCallers` calls `SeedCorpus` and `GoldenPatch(t, "nvd", ...)` from parallel subtests |
| Strict `TestSeedCorpus` | `internal/testutil/seedcorpus_test.go` | parallel; pins the eight feeds by name, 71 stored CVEs, 21 EPSS scores, and advisories per source (NVD 29, MITRE 39, GHSA 12, OSV 68, KEV 10, MSRC 3, Red Hat 5) |
| Transport tests | `internal/testutil/fixturetransport_test.go` | the header is removed (on a copy of the request) and a non-loopback host is refused |

## Key implementation decisions

- **Guard instead of a production change.** `nvd.New` reads `NVD_API_KEY` from the environment; stopping that needs a constructor option in production code. Without the `t.Setenv`, a developer's real key is read, so the fixture transport removes the header before any request leaves the process, and refuses non-loopback hosts so that a URL the rewrite does not match (`URLRewriteTransport` passes those through) cannot reach a real upstream.
- **Advisory counts read from a first strict run.** They equal the patch counts per feed, one `cve_sources` row per patch.

## Gotchas discovered

- With the loopback check disabled in the break test, the refused-host test's request really went to `services.nvd.nist.gov` (a GET without credentials). The test is only safe while the guard holds; that is what it checks.

## Quality checks

- Red first: `TestSeedCorpus_ParallelCallers` panicked with "test using t.Setenv ... can not use t.Parallel"; the transport tests did not compile.
- Green: `internal/testutil` `TestSeedCorpus`, `TestSeedCorpus_ParallelCallers`, both `TestFixtureTransport_*` (6 cases pass). `internal/merge` `TestMaterialHash_GoldenCorpusMatchesPins`, `TestSeedCorpus_StoresOnlyCanonicalEcosystems` and three `GoldenPatch` callers (13 cases pass): the patches are unchanged.
- Break tests: the restored `t.Setenv` made the parallel-caller test panic; dropping MSRC from the seed order failed the strict test on feeds, CVE count and advisories; not removing the header and not checking the host each failed their transport test.
- `golangci-lint run --allow-parallel-runners ./internal/testutil/...`: 0 issues.
- Full suite: not run (targeted runs only, campaign rule).
