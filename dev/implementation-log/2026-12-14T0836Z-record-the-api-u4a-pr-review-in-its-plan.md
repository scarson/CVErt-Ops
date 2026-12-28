# Record the API-U4a PR review in its plan

## What was built

| Item | Description |
|---|---|
| Timing tables | Relabelled: the figures cover the 47 converted parallel tests and exclude the serial `TestCreateInvitation_EmailFailureDoesNotBlock`. The numbers are unchanged. |
| Timing conclusion | Qualified: no saving was observed at 24 slots, and competing workloads differed between the two states, so the effect is inconclusive. The one four-slot pair (27 % shorter parallel execution) needs measurement under controlled load. |
| Concurrent caller note | `doAuthed` has two `t.Fatalf` paths reachable from the worker goroutines of `auth_test.go:2274-2295` (request construction and transport error), not one. |
| Results and banners | Record the Astra PR review (turn 7) of PR #366, its corrections and the checks for `8a0c16c2`. |

## Quality checks

- Docs only. The checks for `8a0c16c2` are in its own entry.
