# Merge rules for KEV ransomware use and KEV dates

Part of the plan that makes CISA KEV ransomware use, date added and due date first-class `cves`
fields (`kev_ransomware_use`, `kev_date_added`, `kev_due_date`, migration 000066).

## What was built

| Feature | Files | Description |
|---|---|---|
| Rows of one source | `internal/merge/sources.go` | `mergeRows` sets ransomware use true if any row does (`anyTrue`), keeps the earliest date added and the latest due date |
| Across sources | `internal/merge/resolve.go` | `ResolvedCVE` gains `KEVRansomwareUse`, `KEVDateAdded`, `KEVDueDate`; same any-true / earliest / latest rules, applied only when `InCISAKEV` resolves true |

## Key implementation decisions

- **The three fields follow `in_cisa_kev`.** `resolve` computes them only when `InCISAKEV` is true,
  so a source that sends KEV values without asserting KEV membership cannot put them on a CVE that
  is not in KEV.
- **`earliest` and `latest` helpers** (nil-ignoring) in `sources.go`. `mergeRows` uses `earliest`
  for `DatePublished` too, which had the same logic inline.

## Quality checks

`go test ./internal/merge/ -count=1 -run 'TestCollapse|TestResolve|TestUnion'` passes, including
`TestCollapse_KEVRansomwareUseIsTrueIfAnyRowIs`, `TestCollapse_KEVDatesTakeEarliestAddedAndLatestDue`,
`TestResolveKEVRansomwareUseAnySource`, `TestResolveKEVDatesEarliestAddedLatestDue`,
`TestResolveKEVDatesFromAnySourceThatSuppliesThem` and `TestResolveKEVFieldsClearedWhenNotInKEV`.
