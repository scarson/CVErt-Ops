# SeedCorpus and GoldenPatch without `t.Setenv`

> **Campaign:** test-suite audit of 2026-12-14, area `infra`, fix unit 1 (findings INFRA-2 and INFRA-15 in `dev/test-suite-audits/2026-12-14/inventory-seedcorpus.md` and `inventory-internal-testutil.md`).
> **Branch:** `claude/test-audit-seedcorpus-parallel`, from `origin/dev`.
> **Size:** small; plan and implementation reviewed together in one Astra turn, as the orchestrator directed for this unit.

## Goal

Let every `SeedCorpus` caller and every NVD `GoldenPatch` caller run in parallel, without changing the corpus, and make the corpus's completeness something a test checks.

`fetchNVDGolden` calls `t.Setenv("NVD_API_KEY", "golden-test-dummy-key")` (`internal/testutil/seedcorpus.go:184`). `t.Setenv` panics in a test that called `t.Parallel`, so all 19 `SeedCorpus` calls and the 11 NVD `GoldenPatch` call sites are serial. The key only selects the NVD adapter's faster limiter, and the golden fetch makes one request (29 results under the 2,000 page size; the response timestamp equals the cursor's `WindowEnd`, so `computeNextCursor` returns "caught up"), so the limiter's first `Wait` returns at once and the key buys nothing.

## Ambient credentials

`nvd.New` reads `NVD_API_KEY` from the environment and sends it in an `apiKey` header (`internal/feed/nvd/adapter.go:82-95,192-195`), and `ghsa.New` reads `GITHUB_GHSA_TOKEN` and sends it as `Authorization: Bearer` (`internal/feed/ghsa/adapter.go:90,179-180`). Without the `t.Setenv`, a developer's real NVD key would be read. Making the adapters not read the environment needs a production change (a constructor option), which is out of scope. Instead, every fixture client `SeedCorpus` and `GoldenPatch` build comes from `newFixtureClient`, whose inner transport, `fixtureTransport` (`internal/testutil/fixturetransport.go`):

- deletes the `apiKey` and `Authorization` headers on a copy of every request, so no credential reaches even the local fixture server; and
- sends only to its own fixture server's scheme and host:port and refuses every other destination, so a URL the rewrite does not match (`URLRewriteTransport` passes those through, `goldenserver.go:46-60`) fails instead of reaching the Internet. Redirects go through the same transport, so they are bound the same way.

Revised after the Astra review (turn 4): the first version stripped only `apiKey` and allowed any loopback host, and its refusal test could reach the real NVD when the guard was broken. The refusal test now runs against a recording transport and never touches the network.

## Steps (TDD)

1. **Red:** a parallel test calling `GoldenPatch(t, "nvd", <a CVE in the NVD fixture>)` (`TestGoldenPatch_NVDInParallelTest`; the strict `TestSeedCorpus` in step 4 covers `SeedCorpus` from a parallel test). Run it through `test-targeted`; it must panic on `t.Setenv` after `t.Parallel`.
2. **Red:** `TestFixtureTransport_DropsCredentialHeaders` (a request to an `httptest` server carrying both headers arrives without them, and the caller's request keeps them) and `TestFixtureTransport_RefusesEveryOtherDestination` (the real upstream, another loopback port, `localhost`, IPv6 loopback and another scheme are refused, and nothing reaches the recording transport underneath).
3. **Green:** delete the `t.Setenv`; add `fixtureTransport` and `newFixtureClient` and build the eight fixture clients in `seedcorpus.go` with it.
4. **Strict `TestSeedCorpus`:** call `t.Parallel`; require the eight feed names exactly; on its own empty database, pin the stored CVE count (`SELECT count(*) FROM cves`), the advisory count per source (`SELECT source_name, count(*) FROM cve_sources GROUP BY source_name`), and EPSS coverage (`SELECT count(*) FROM cves WHERE epss_score IS NOT NULL`). Baseline expectations: 166 patches (NVD 29, MITRE 39, GHSA 12, OSV 68, KEV 10, MSRC 3, Red Hat 5), 71 CVEs, 21 scores; the per-source row counts are read from the first strict run and pinned. Remove the stale GHSA comment.
5. **Evidence:** `TestMaterialHash_GoldenCorpusMatchesPins` (`internal/merge`) passes, showing the corpus is unchanged; the `internal/testutil` tests touched pass; break tests: restoring the `t.Setenv` makes step 1 panic, dropping one feed from the seed order makes step 4 fail. `golangci-lint run --allow-parallel-runners ./internal/testutil/...`.

## Not in this unit

The corpus template (fix unit 3), adoption of `t.Parallel` by callers in other packages (their owning sessions, after this merges), the NVD golden test's own `t.Setenv` in `internal/feed/nvd/golden_test.go:214` and `internal/feed/epss/golden_test.go` (owned by `store-data`).
