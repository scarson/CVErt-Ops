# Fix-status assembly per distribution release

> **Date:** 2026-12-11
> **Branch:** `claude/distribution-fix-status`
> **Plan:** `dev/plans/2026-12-10-distribution-fix-status-plan.md` (fix status per Linux distribution release, section 2.3: the fix-status endpoint's response and its date provenance)

## What was built

| Feature | Files | Description |
|---|---|---|
| Tracker record IDs of a CVE | `internal/check/advisory.go` (`TrackerIDsFor`) | Returns `UBUNTU-`, `DEBIAN-` and `ALPINE-` + the CVE ID, built from `distroCVEPrefixes`, the same list `CVEIDsFor` reads. Any ID that is not a CVE ID gives an empty, non-nil slice. |
| Fix-status assembly | `internal/fixstatus/assemble.go` (`Assemble`, `Input`, `SourceRow`, `FirstSeenRow`, `Response`, `Release`, `Package`) | Pure function from a CVE's stored data (its row's status and published date, the OSV `cve_sources` rows of the CVE and its tracker records, its Red Hat enrichment JSON, and the `cve_fix_first_seen` rows of the CVE and its tracker records) and `now` to the fix-status response. The input types do not depend on sqlc types; the response types carry the JSON tags of the documented shape. |

## Key implementation decisions

- **Tracker records are read beside the CVE.** OSV stores per-CVE distribution tracker records (`DEBIAN-CVE-X`, `UBUNTU-CVE-X`, `ALPINE-CVE-X`) under their own IDs, and they hold most Debian, Ubuntu and Alpine data for a CVE. The caller passes their rows in with the CVE's; `TrackerIDsFor` gives the IDs. A tracker record's published date never dates a fix: only rows whose source ID is a fix advisory (`check.IsFixAdvisory`) do.
- **Entry identity.** OSV entries are keyed by ecosystem, folded package name, status and fixed version; Red Hat entries the same, with source `redhat`. The shown name is the bytewise smallest spelling, so row order cannot change the answer. Advisory IDs are the union of the rows' `source_id`s, tracker records included, sorted.
- **`fixed_version`, `fixed_at` and `fixed_at_source` are null unless the entry is `fixed`.** `fixed_at_source` is `unknown` only for a fix with no date. `last_affected` is not exposed (YAGNI); all ranges of one package with only a last affected version make one `fixed_version_unknown` entry.
- **Fix date order.** The earliest fix-advisory `published` date (or Red Hat `release_date`, not gated on the advisory type, so RHBA and RHEA dates count); else the earliest `first_seen_at` among the matching first-seen rows (ecosystem, folded name, fixed version); but if any matching row has a NULL `first_seen_at`, the fix predates tracking and the date is unknown. A fix advisory with no `published` date falls through to first seen. A Red Hat `release_date` that does not parse as RFC 3339 counts as absent.
- **Red Hat CPE to ecosystem.** `cpe:/o:redhat:` or `cpe:/a:redhat:` is replaced by `Red Hat:`, the rest kept verbatim. Any other CPE (another vendor, `cpe:/h:`, CPE 2.3 form, upper case, nothing after the prefix) is skipped, since it names no release.
- **Red Hat package strings.** `name-epoch:version-release` splits at the second-to-last `-`; the fixed version keeps the epoch (`0:2.50.4-1.el8_10`) because OSV's Red Hat ranges spell fixed versions with it (`1:3.0.7-27.el9` in the merge and migration tests), so a first-seen row recorded from OSV can match. A string without a numeric epoch, a version and a release (a container image digest such as `quay/quay-rhel8:sha256:...`, a module stream, an epoch-less NEVRA) keeps its whole string as the name and becomes `fixed_version_unknown` with no fixed version: Red Hat shipped a fix but its version cannot be read, so the release is not shown as fixed on it.
- **Red Hat package_state** entries carry no fixed version and no advisory IDs (`[]`); duplicates collapse.
- **`days_unfixed`** counts whole days, rounded down, from `date_published` to `now`; a published date after `now` gives 0, and no published date gives null.
- **Rejected or withdrawn CVE** (case-insensitive): `releases: []` and `sources_unavailable: []`; the rows are not parsed.
- **`sources_unavailable`** names `osv` once however many OSV rows fail to parse, and `redhat` when the enrichment JSON does not parse (including a field of the wrong type); sorted. An empty enrichment input means the CVE has no Red Hat row.
- **Order.** Releases by distribution, then release, bytewise (so `enterprise_linux:10` sorts before `enterprise_linux:7`; the frontend may reorder), then ecosystem; packages by name, source, status and fixed version.

## Gotchas discovered

- **Red Hat API product CPEs usually lack OSV's repository stream.** The Red Hat golden fixture's `affected_release` CPEs are `cpe:/a:redhat:enterprise_linux:8`, while OSV names `Red Hat:enterprise_linux:8::appstream`. Mapped verbatim, Red Hat API entries and OSV entries for the same RHEL major land in different releases (`enterprise_linux:8` and `enterprise_linux:8::appstream`), and a Red Hat entry's first-seen lookup matches OSV-recorded rows only when the ecosystems agree. Kept verbatim as the plan says; the endpoint or frontend task can decide whether to group them.
- **Non-RHEL Red Hat products** (`cpe:/a:redhat:quay:3`, `rhel_eus`, `rhel_aus`, OpenShift) become `Red Hat:<product>:<version>` releases.
- **`lists_fixes_only` is true for Red Hat**, from `ecosystem.ListsFixesOnly`, though Red Hat's API lists unfixed package states.

## Quality checks

- **Tests:** `go test ./internal/fixstatus/ ./internal/check/ -count=1` (both whole packages, no database) pass. New tests: `TestTrackerIDsFor` (6 IDs, each checked to map back through `CVEIDsFor`), `TestAssemble` (26 cases: each OSV status, every Red Hat fix state including an unknown one, worst-first release status, the three fix date sources, a tracker record's and a CVE record's earlier published date ignored, a NULL first-seen row, first-seen name folding, Ubuntu Pro and FIPS streams kept apart, tracker records of three distributions, one entry from several rows and spellings, a withdrawn row, non-distribution ecosystems, unreadable OSV rows, unreadable Red Hat JSON, both unreadable, OSV and Red Hat entries for one name, Red Hat dates from RHBA, missing and unparseable `release_date`, foreign CPEs, a non-NEVRA package, an empty enrichment object), `TestAssembleWithdrawnOrRejectedCVE` (3 spellings), `TestAssembleDaysUnfixed` (4), `TestAssembleJSONShape` (exact JSON, nulls and empty lists), `TestSplitEcosystem` (6), `TestRedHatEcosystem` (10), `TestParseNEVRA` (14).
- **Red run:** both packages failed to build on the undefined names before the implementation.
- **Break tests:** treating every row as a fix advisory failed 8 `TestAssemble` cases; ignoring a NULL first-seen row failed the predates-tracking case. Both restored.
- **golangci-lint** (`./internal/check/... ./internal/fixstatus/...`): 0 issues.
