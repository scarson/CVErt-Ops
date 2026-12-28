# Fix-advisory prefixes and fix status mapping

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.3: statuses and the `fixed_at` sources of the fix-status endpoint)

## What was built

| Feature | Files | Description |
|---|---|---|
| Fix-advisory predicate | `internal/check/advisory.go` (`fixAdvisoryPrefixes`, `IsFixAdvisory`) | An advisory ID is a distribution fix advisory when it starts with `DSA-`, `DLA-`, `USN-`, `RHSA-`, `ALSA-`, `RLSA-`, `SUSE-SU-` or `openSUSE-SU-`. The list sits beside `distroCVEPrefixes`, the per-CVE tracker record prefixes. Only a fix advisory's `published` date may be shown as the date a fix shipped. |
| Statuses and mappings | `internal/fixstatus/status.go` (new package) | `Status` and its eight values (`fixed`, `fixed_version_unknown`, `affected_no_fix`, `not_affected`, `fix_deferred`, `will_not_fix`, `out_of_support`, `under_investigation`); `FromRange` (OSV range fixed and last affected versions to a status); `FromRedHatFixState` (Red Hat `package_state` `fix_state` to a status); `Worst` (a release's status from its packages'). Pure functions; the endpoint's assembly will be added to this package. |

## Key implementation decisions

- **Tracker records are excluded by the prefix list itself.** No fix-advisory prefix overlaps `CVE-` or a `<distro>-CVE-` tracker prefix, and `TestFixAdvisoryPrefixesExcludeTrackerRecords` fails if a prefix added later does. `IsFixAdvisory` therefore needs no separate tracker check. Breaking the list with `DEBIAN-` fails both that test and the `DEBIAN-CVE-*` row of `TestIsFixAdvisory`.
- **Matching is case-sensitive**, as for `distroCVEPrefixes`; OSV IDs have one spelling (`openSUSE-SU-`, not `OPENSUSE-SU-`).
- **Red Hat fix states are matched exactly** on Red Hat's title-case values; any other spelling is an unknown state. The Red Hat proposal's count of 471,019 stored entries (`dev/plans/2026-11-13-redhat-unfixed-package-states-proposal.md`) shows only the six title-case values.
- **An unknown `fix_state` maps to `affected_no_fix`.** `package_state` never holds a fixed package (Red Hat lists fixes in `affected_release`), so an unknown state is an unfixed one, and it must not read as `not_affected`. The adapter's `worstFixState` also ranks unknown states worst.
- **`FromRange` gives `fixed` when a range has both a fixed and a last affected version.** OSV allows only one of them per range, so this case does not occur in valid data.
- **`Worst` ranks a value outside the eight statuses as worst of all**, so a programming error shows up instead of being hidden by a better status, and it returns `""` for an empty list.

## Gotchas discovered

- **The OSV golden archive (`internal/feed/osv/testdata/golden/all.zip`) holds no `RHSA-`, `ALSA-`, `RLSA-` or SUSE records**, so the table test uses the documented OSV ID formats (`RHSA-2025:23975`, `SUSE-SU-2024:1234-1`). It also holds `BELL-CVE-*` (Alpaquita) per-CVE records, which are not in `distroCVEPrefixes`; they are not fix advisories either, since no fix prefix matches them.

## Quality checks

- **Tests:** `go test ./internal/check/ ./internal/fixstatus/ -count=1` (both whole packages, no database) pass. New tests: `TestIsFixAdvisory` (19 IDs: the eight prefixes, three tracker records and a CVE record, and look-alikes such as `RHBA-`, `SUSE-RU-`, `OPENSUSE-SU-`, lower case), `TestFixAdvisoryPrefixesExcludeTrackerRecords`, `TestStatusJSONValues`, `TestFromRange`, `TestFromRedHatFixState` (six known values, unknown, wrong case, leading space, empty) and `TestWorst` (every ordered pair of the eight statuses in both argument orders, plus mixed lists, an unknown value and an empty list).
- **Red run:** before the implementation both packages failed to build on the undefined names.
- **golangci-lint** (`./internal/check/... ./internal/fixstatus/...`): 0 issues.
