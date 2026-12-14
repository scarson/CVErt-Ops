# Adapter tests on testutil/reroute

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, U-feed-3 (SD-56, SD-43, H-5). Plan: `dev/plans/2026-12-14-adapter-tests-on-testutil-reroute-plan.md`. Commit `3776f762` on branch `claude/feed-reroute-transport`.

## What was built

The nine copied `redirectTransport` types (eight adapter tests and the OSV archive ingest test) are deleted; their 54 construction sites use `reroute.To(serverURL)` (PR #447). Checked per copy before converting: every inner transport was `http.DefaultTransport`, as reroute's is; every target was a plain-HTTP `httptest` server, so EPSS's forced `http` scheme changes nothing; no copy set `req.Host`; and no test reads the request it sent, so reroute working on a clone, where seven copies changed the caller's request, changes nothing a test sees. 295 lines removed, 74 added. No production code changed.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\` (`*rr-*`), every test in the nine files by name. The runs were taken after 14:45 UTC, so the host's pause from about 12:20 to 14:45 UTC does not affect them.

- Case sets: `diff-cases` SAME per package (epss 40, ghsa 53, kev 73, mitre 57, msrc 19, nvd 68, osv 56, redhat 43, ingest 1).
- Per-file construction sites before and after: 11/11, 11/11, 5/5, 1/1, 6/6, 9/9, 1/1, 9/9, 1/1 (table in the plan, with the grep commands).
- Break per package, at the transport and without dialing: every `reroute.To(...)` given `""` ("needs a scheme and a host"); failing tests: epss 13, ghsa 10, kev 8, mitre 5, msrc 7, nvd 13, osv 5, redhat 8, ingest 1. Restored with `git checkout --`.
- `--race --count 3`: PASS for the nine sets.
- Astra review (turn 21): no findings; it confirmed all 54 targets, the 42 inner transports and the per-file table.
- `golangci-lint run --allow-parallel-runners ./internal/feed/... ./internal/ingest/...`: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
