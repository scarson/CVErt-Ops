# Say what the lockout casing test covers

## What was built

| Item | Description |
|---|---|
| `TestDBLockout_CaseInsensitive` doc comment (`internal/api/lockout_test.go`) | States that the test covers a login typed in a different case from a lowercase stored address, and does not cover an address stored with capitals, for which the manager's lowercased lookup matches no row. A reader of the test name must not conclude that lockout is case-insensitive in general (the orchestrator's instruction, after the lockout defect was reported). |

## Quality checks

- Comment only. `go vet` clean; `TestDBLockout_CaseInsensitive` PASS (`api-u11-comment`).
