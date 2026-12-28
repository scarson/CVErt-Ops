# A fire at the current hash retires superseded fan-out payloads

> **Date:** 2026-12-14
> **Commits:** `0eb7804c` on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`, Phase 4 Task 4 (design: `dev/plans/2026-12-13-alert-fanout-recorded-on-event-design.md`, "Writers": "Which payloads a fire supersedes" and "Statement form")

## What was built

| Feature | Files | Description |
|---|---|---|
| Supersession in `RecordAlertEvent` | `internal/store/queries/alert_rules.sql`, `internal/store/generated/alert_rules.sql.go` | One statement: `fired` (the upsert, returning `id, org_id, rule_id, cve_id, material_hash`) and a sibling `retired` CTE, the design's text exactly. It sets `fanout_payload` to null on the rule's other events for the CVE when the event's hash is not the CVE's current hash and a fired row is at the current hash. The query still returns `SELECT id FROM fired` |
| Supersession in the page upsert | same files (`RecordActivationAlertEvents`) | The same `retired` CTE. The query changes from `:execrows` to `:one` and returns `SELECT count(*) FROM fired`, so retirements are not counted. The generated method still returns `int64`, so `writeSuppressedPage` and both page writers did not change |
| Doc comments | `internal/store/alert_rule.go` | `RecordAlertEvent` and `writeSuppressedPage` describe supersession |
| Tests | `internal/store/alert_rule_test.go`, `internal/store/alert_event_activation_test.go` | The plan's seven scenarios. Helpers `cveVersions` (CVE versions that differ only in CVSS v3 score), `assertOwed`, `mustRecordNewFire`, `suppressionCases` |

## Key implementation decisions

- **Fixture versions differ only in CVSS v3 score.** `cveVersions.at` fails the test if a new score gives a hash an earlier score gave, or if re-ingesting a score does not give back its earlier hash. A one-off check confirmed this before the scenarios were written (scores 5.0, 6.0 and 7.0 gave three hashes, and each re-ingest gave back its own).
- **Scenario 6 is in `alert_event_activation_test.go`**, with the other page-writer tests. The plan lists that file under Files.
- **Each suppression variant is its own subtest with its own org**, so a suspension in one subtest does not affect another.

## Gotchas discovered

- **The second 6(a) mutation does not isolate P_M.** It keeps the first mutation's replacement of the fired-row `EXISTS`, so X's owed payload at A is also retired, and both the P_A and the P_M assertions fail. The pair still shows what P_M is for: it passes under the first mutation and fails under the second, so P_M on its own detects retirement of the payload of a CVE with no `cves` row. The coordinator accepted this as it is, with no extra mutation or fixture variant. The controller records the plan deviation.
- **A CVE ID with no `cves` row can have an event.** `RecordAlertEvent` does not check `cves`, so the 6(a) fixture records M's event through it, as the plan says.
- `sqlc generate` again rewrote every generated file with LF endings. Only `alert_rules.sql.go` had real changes; the rest were restored with one pathspec.

## Quality checks

- **Red run:** scenarios 1 (both subtests), 6(b), 6(c) and 7 failed because the older payload was still present. The characterization scenarios 2, 3, 4, 5 and 6(a) passed.
- **Mutation checks:** run on `alert_rules.sql` copied outside the repository; after each, the copy was put back, its sha256 checked, and the code regenerated:
  - scenario 2: `RETURNING ae.id` / `SELECT id FROM retired`. All three subtests failed.
  - scenario 3: the conditions replaced by `ae.material_hash <> f.material_hash`. Both subtests failed.
  - scenario 4: the fired row's current-hash condition dropped. Both subtests failed.
  - scenario 5: the fired-row `EXISTS` replaced by the statement's parameters. The test failed.
  - 6(a), first mutation: only P_A failed.
  - 6(a), second mutation: P_A and P_M both failed (see Gotchas).
- **Characterization:** the existing `RecordAlertEvent`, activation, suspension and resolution tests in `internal/store` passed (41 top-level tests).
- **Tests:** `go test ./internal/store ./internal/alert -count=1 -timeout=600s` passed: store 82 s, alert 231 s (804 top-level tests in the two packages).
- **go vet ./...:** clean.
- **golangci-lint run --allow-parallel-runners:** 0 issues.
