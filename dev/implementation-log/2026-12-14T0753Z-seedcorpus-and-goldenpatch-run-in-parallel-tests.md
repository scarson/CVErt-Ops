# SeedCorpus and GoldenPatch run in parallel tests

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-seedcorpus-parallel`
> **Plan:** `dev/plans/2026-12-14-seedcorpus-without-setenv.md` (test-suite audit, fix unit 1, findings INFRA-2 and INFRA-15)

## What was built

| Change | File | Description |
|---|---|---|
| No `t.Setenv` | `internal/testutil/seedcorpus.go` | `fetchNVDGolden` no longer sets `NVD_API_KEY`. The golden fetch makes one request, so the faster limiter the key selected never waited; the `t.Setenv` only made every `SeedCorpus` caller and every NVD `GoldenPatch` caller serial |
| Fixture client | `internal/testutil/fixturetransport.go` | `newFixtureClient` builds the eight fixture clients; its `fixtureTransport` sends only to its own fixture server (scheme and host:port) and removes the `apiKey` and `Authorization` headers on a copy of each request |
| Strict `TestSeedCorpus` | `internal/testutil/seedcorpus_test.go` | parallel; pins the eight feeds by name, 71 stored CVEs, 21 EPSS scores, and advisories per source (NVD 29, MITRE 39, GHSA 12, OSV 68, KEV 10, MSRC 3, Red Hat 5) |
| NVD parallel test | `internal/testutil/seedcorpus_test.go` | `TestGoldenPatch_NVDInParallelTest` calls `GoldenPatch(t, "nvd", ...)` from a parallel test |
| Transport tests | `internal/testutil/fixturetransport_test.go` | both credential headers removed and the caller's request unchanged; every other destination refused with nothing reaching the network |

## Key implementation decisions

- **Guard instead of a production change.** `nvd.New` reads `NVD_API_KEY` and `ghsa.New` reads `GITHUB_GHSA_TOKEN` from the environment; stopping that needs a constructor option in production code. The fixture transport removes both headers before any request leaves the process, and accepts only its own fixture server, so a URL the rewrite does not match (`URLRewriteTransport` passes those through) cannot reach a real upstream; redirects go through the same check.
- **Advisory counts read from a first strict run.** They equal the patch counts per feed, one `cve_sources` row per patch.
- **No second full seed in the parallel test.** The strict `TestSeedCorpus` already calls `SeedCorpus` from a parallel test.

## Gotchas discovered

- The first version of the transport stripped only `apiKey`; the GHSA adapter sends its token as `Authorization`, which reached the fixture server. Found by the Astra review.
- The first refusal test used a real upstream URL, so with the guard broken it really reached `services.nvd.nist.gov` (a GET without credentials), and offline it could pass on any network error. It now runs against a recording transport.

## Quality checks

- Red first: the NVD parallel test panicked with "test using t.Setenv ... can not use t.Parallel"; the transport tests did not compile.
- Green: 8 `internal/testutil` tests, 13 cases (`TestSeedCorpus`, `TestGoldenPatch_NVDInParallelTest`, both `TestFixtureTransport_*`, and the four golden-server tests). `internal/merge` `TestMaterialHash_GoldenCorpusMatchesPins`, `TestSeedCorpus_StoresOnlyCanonicalEcosystems` and three `GoldenPatch` callers pass (13 cases). Those tests, with a reading of the code paths (the key affects only the NVD limiter and a request header the fixture server ignores), show the corpus is unchanged; the hash pins alone do not cover every patch field.
- Break tests: the restored `t.Setenv` made the NVD parallel test panic; dropping MSRC from the seed order failed the strict test on feeds, CVE count and advisories; not removing `Authorization` failed the credential test; disabling the destination check failed the refusal test with every request stopped at the recording transport.
- `golangci-lint run --allow-parallel-runners ./internal/testutil/...`: 0 issues.
- Astra review: turn 4 found two blocking issues (the GHSA header, the networked refusal test) and four smaller ones, all fixed.
- Full suite: not run (targeted runs only, campaign rule).
