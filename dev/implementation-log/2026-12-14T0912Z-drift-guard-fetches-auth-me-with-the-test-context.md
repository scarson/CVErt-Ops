# Drift guard fetches /auth/me with the test context

## What was built

| Item | Description |
|---|---|
| `fetchMe` (`internal/api/testserver_registration_test.go`) | Sends `GET /api/v1/auth/me` with `doAuthed` and the context it receives, instead of `testServer.do`, which used a background context and left the parameter unused (`revive` unused-parameter). |

## Quality checks

- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- `TestCallerHelpersMatchRegistration` (`api-drift-guard-lintfix`): PASS.
