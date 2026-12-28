# Test-suite audit: the old null-byte test is left; its deletion is proposed to Sam

**Date:** 2026-12-14, 21:38 UTC. **Commit:** documents only.

- `DECISIONS.md`, top section, new entry: `TestNullByte_CVEEndpoint` in `internal/api/smoke_test.go` is not strengthened. The `api` session found that the route test PR #482 added (`TestNullByteRefusal_CVERoutes`) already asserts the stronger contract on the same route. The old test stays on `dev`; whether to delete it, fold it in or leave it is Sam's decision, and the orchestrator recommends deletion.
- `FINDINGS.md` section 7: the row no longer says the test will be strengthened.

Full suite: not run since `36c52358`.
