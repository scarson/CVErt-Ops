# Check target block: acceptance rules the first review left open

## What was built

| Feature | Where |
|---|---|
| A `cannot_evaluate` target record needs a non-empty reason, which is always counted against `cannot_evaluate_by_reason` | `internal/apiclient/check.go` (`targetFault`) |
| An affected target record needs an item priority, and its tier may not be above the item's when both tiers are known | `targetFault`, `priorityTiers` |
| Item reason `distro_package_not_found` refuses any target record and any advisory count | `targetFault` |
| `fixFault`: `fixed_version` and `fix_major` together, never an empty `fixed_version`, `fix_ecosystem` only beside a `fixed_version`; applied to every listed advisory in every run (`contradiction`) and to every target record | `internal/apiclient/check.go` |
| Guard `TestCheckPriorityTiersMatchServer` against `priorityOrder` in `internal/check/priority.go` | `internal/apiclient/rules_internal_test.go` |
| Accepting cases for the two unevaluated answers (invalid item, item over its candidate limit) and for each new rule's legitimate neighbour | `internal/apiclient/check_target_test.go` |

## Key implementation decisions

- **Fix-member rule on listed advisories too** — `evaluateAdvisory` builds every listed advisory's fix the same way (`PickFix` returns a version with its major, `fixEcosystem` only beside it), so the rule holds for untargeted runs as well.
- **The `distro_package_not_found` rule stays in `targetFault`** — that is where the brief put it. Its count half would also hold for untargeted runs.

## Quality checks

- **go build ./...:** pass.
- **golangci-lint (`internal/apiclient`):** 0 issues.
- **Tests:** `TestCheckTargetResponse` and `TestCheckListedFixMembers` red (each new refusal accepted), then green with `TestCheckPriorityTiersMatchServer`; whole `internal/apiclient` once: pass. `openapi.json` unchanged.
