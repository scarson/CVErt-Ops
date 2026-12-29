# Watchlist versions decided once per recorded alert

## What was built

Recording an alert judges the match again in the transaction that writes the event (`AlertRecheck`). After the write, the store read and compared the same items a second time to name the matched packages in the payload. Now the recheck does both: `store.NamedVersionMatches` returns the packages and the CVEs that do not match from one reading, and the event is written with its complete payload. `addMatchedPackages` and the query `SetAlertEventPayload` are gone. Payloads are the same as before.

## Key decisions

- **`AlertRecheck.Match` takes `namePackages`.** Only the write of one event that will be delivered asks for them. A resolve, a suppressed fire and a suspended org's page do not. Naming decides every version for every CVE, while the plain decision stops at the first match, so it is for few CVEs.
- **The packages are decided before the items without a version.** A CVE that has a matching package needs no other test. One that has none is then tested against the items without a version.
- **A list without versions** reads nothing for its payload, because the candidate query already says that it holds none.

## Measurements

Same method and archives as in "Watchlist version measurements after the reviews": a batch of 1,000 CVEs whose matches all raise new alerts, less the same batch with its alerts open, divided by the alerts. Two runs of each in the order before, after, after, before, mean of the two medians.

| Items | Code | Alerts | Before | After |
|---|---|---|---|---|
| 2,000 | no versions | 68 | 13 ms | 10 ms |
| 2,000 | versions | 35 | 27 ms | 17 ms |
| 10,000 | no versions | 333 | 22 ms | 21 ms |
| 10,000 | versions | 140 | 67 ms | 40 ms |

The evaluation of one CVE whose alert is open did not change. A chunk of 5,000 CVEs that all raise an alert against 10,000 items with versions would take between 3 and 4 minutes of the 10 that a job may run, without the fan-out to channels.

## Quality checks

- `TestMatchedPackages_ReadOnce` counts the readings, and failed before the change for a list with versions and one without. It also covers a CVE that matches an item with a version and one without.
- `go test ./... -count=1 -timeout=600s`: all 52 packages with tests pass. `golangci-lint run`: 0 issues.
