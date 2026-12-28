# Document watch-scoped API keys in PLAN.md and the client design

> **Date:** 2026-12-10
> **Branch:** `claude/scoped-api-keys-170732`
> **Plan:** `dev/plans/2026-12-10-scoped-api-keys-plan.md` (API keys limited to a "watch" scope), the docs task in section 3

## What was built

| Change | Files | Description |
|---|---|---|
| API key requirements | `PLAN.md` §7.1 | A "Route scope" bullet under the API key implementation notes: `full` and `watch`, the watch-key role rule (member only, 422 at `body.role`), the allow-list, the 403 `urn:cvert:error:key_scope`, deny-by-default enforcement on the root router's matched pattern in `tryAPIKeyAuth`, the allow-list file and the route inventory test. |
| RBAC | `PLAN.md` §7.3 | One paragraph after the permission matrix: a watch key acts as a member on its allow-list only and every other row answers it 403. |
| Endpoints | `PLAN.md` Appendix B | The key create line names the optional `scope`; the list line says entries show it; the `whoami` line lists scope among the key fields. |
| Client design | `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` | One sentence after the "Not in scope" list saying a `watch` scope now exists, with the plan file name. The design is otherwise unchanged. |

## Key implementation decisions

- The client design keeps its statement that scoped keys were out of its scope; the added sentence records only that the server now offers the watch scope.

## Quality checks

- Docs only; no tests run for this commit.
