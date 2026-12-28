# Fix-status assembly review follow-ups

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.3: the fix-status endpoint's response)
> **Follows:** `2026-12-11T1208Z-fix-status-assembly-per-distribution-release.md` (the pure assembly function `fixstatus.Assemble`)

## What was built

| Change | Files | Description |
|---|---|---|
| Package order by folded name | `internal/fixstatus/assemble.go` (`foldedPackage`, `comparePackages`) | A release's packages sort by folded package name first, then display name, source, status and fixed version, so one package's OSV and Red Hat entries sit together whatever their case (OSV `OpenSSL` beside Red Hat `openssl`, with `libfoo` before both and `Zlib` after). |
| Unparsed OSV source IDs | `internal/fixstatus/assemble.go` (`Response.UnparsedSourceIDs`, `addOSV`) | The `source_id`s of OSV rows whose JSON cannot be parsed, sorted and without duplicates, never nil, tagged `json:"-"` so it is not in the response body. The endpoint handler can log them. An unparseable Red Hat enrichment is not listed: a CVE has one such row, and `sources_unavailable` names it. |
| Red Hat entry key helper | `internal/fixstatus/assemble.go` (`redHatKey`) | One constructor for the Red Hat entry key, used by the three Red Hat statement kinds. |
| Doc corrections | `internal/fixstatus/status.go`, `internal/fixstatus/assemble.go` | `StatusFixedVersionUnknown` also covers a Red Hat fix whose package string cannot be read. The Red Hat CPE comment states that API CPEs usually lack OSV's repository stream. |

## Key implementation decisions

- **Red Hat API releases stay separate from OSV's Red Hat releases.** Red Hat API CPE remainders usually lack OSV's repository stream (`enterprise_linux:8`, where OSV names `enterprise_linux:8::appstream`), so their entries form separate releases, and first-seen lookups, whose rows the merge records from OSV ranges, rarely match a Red Hat API entry. The plan's coordinator decided to keep them as separate releases and not group them; the PR lists this decision.
- **An OSV row with nil or empty `normalized_json` counts as unparseable**: `osv` goes in `sources_unavailable` and its `source_id` in `UnparsedSourceIDs`.
- **Empty Red Hat package names are kept** under the empty name, so an unfixed `package_state` is never hidden. An `affected_release` without a package has no readable fixed version and is `fixed_version_unknown`.
- **An `affected_release` with an empty advisory contributes no advisory ID**; the entry's `advisory_ids` is `[]`.

## Quality checks

- **Tests:** `go test ./internal/fixstatus/ ./internal/check/ -count=1` pass. `TestAssemble` now has 30 cases. The 4 new cases are: an OSV row with nil, empty and duplicate unparseable JSON; Red Hat entries with an empty package name in `affected_release` and `package_state`; an `affected_release` with no advisory; and packages of one folded name sitting together across sources and case. Every case now also checks `UnparsedSourceIDs`.
- **Red run:** with the field declared but not filled, all `TestAssemble` and `TestAssembleWithdrawnOrRejectedCVE` cases failed. Removing the folded-name sort key alone failed the ordering case; restored.
- **golangci-lint** (`./internal/check/... ./internal/fixstatus/...`): 0 issues.
