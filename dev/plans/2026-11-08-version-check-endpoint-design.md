# Design: the version check endpoint (MATCH-1)

Date: 2026-11-08. Author: Claude, for Sam. Status: approved by Sam on 2026-11-09. No implementation code or migration exists yet.

## 1. Goal and scope

`POST /api/v1/orgs/{org_id}/check` answers, for a list of exact component versions: which advisories affect this version, which range matched, and what version fixes it. It is for components that per-host scanners cannot see, such as Node, PHP and .NET in runner tool caches. Scripts, the planned API-client CLI (`check` command) and the planned MCP server (`check_components` tool) are its callers.

**The failure to design against is a wrong "not affected".** It tells someone to stop looking. Every rule below that has to choose picks "affected" or "cannot evaluate" over "not affected".

**Not in scope:** joining distro records to their CVE (requirement DATA-3, section 6), scoped API keys (AUTH-3), per-key rate limits (AUTH-7), a version condition in alert rules, and Windows build comparison (DATA-8).

**Evidence.** Code was read at `origin/dev` commit `bbc7440`. Upstream data was read on 2026-11-08 from `api.osv.dev`, `cveawg.mitre.org` and the NVD API, and from the golden fixtures in this repository. Query plans were measured on PostgreSQL 18 with synthetic data (section 9). **None of this has run against a full ingest of live feeds.** Section 13 lists what to measure when one exists.

The data rules come from `dev/plans/2026-11-08-cve-range-data-batch-design.md` section 9 (four rules for this endpoint). Section 4 of this document applies the third rule to data sources that design did not cover, and section 5 narrows its completeness rule for distro ecosystems.

## 2. Findings that shaped the design

| Finding | Evidence | Consequence |
|---|---|---|
| OSV names distro **source** packages. `php` on `Ubuntu:26.04:LTS` has no records; `php8.5` has four. | OSV API query for each name. | The acceptance example naming `php` cannot pass as written. See section 6. |
| Binary package names exist only in Ubuntu's `ecosystem_specific.binaries`, which is not stored. Debian records have no binary list. | OSV records for `php8.3` on Ubuntu and `curl` on Debian. | A binary name finds nothing, which would read as a clean answer unless handled (section 6). |
| Package rows for distro advisories already exist, under `UBUNTU-CVE-*`, `DEBIAN-CVE-*` and `USN-*` IDs. | The OSV adapter stores them; real records carry the correct fixed version. | The endpoint looks up by package, so it can answer without the join. |
| KEV and EPSS are written to the `CVE-*` row. A `UBUNTU-CVE-*` row is a different row, and merge resolves each row alone. | `internal/feed/kev/adapter.go`, `internal/merge/resolve.go`. The requirement lists CVE-2026-109618 and CVE-2026-109619 as in KEV. | Read from its own row, the acceptance example's Ubuntu record reports `in_cisa_kev: false` for an exploited CVE (section 6). |
| A CNA's `defaultStatus: unaffected` is not reliable. CVE-2026-56847 lists `26.5.0` with `lessThanOrEqual: 26.5.0` and default `unaffected`, while NVD records 26.0.0 to 26.5.0 as vulnerable. | CVE record and NVD API. | Read literally, Node 26.4.0 is "not affected" on a CVE that affects it. CNA data must never clear a version (section 4.3). |
| `defaultStatus: affected` is also unreliable. CVE-2024-4577 lists ranges per PHP branch with default `affected`, so a fixed version falls through to "affected". | CVE record. | The default status can neither clear nor condemn a version. |
| Multi-branch `changes[]` cannot be read literally in one direction. CVE-2024-7347 (nginx) says unaffected at 1.26.2 and 1.27.1 inside one range, so a literal reading clears 1.27.0, which is affected. CVE-2021-44228 steps to `affected` again at 2.4 and 2.13.0. | CVE record, golden MITRE archive. | A step to `affected` is trusted. A step to `unaffected` is not (section 4.3). |
| Node CNA records use `{version: "12.0", lessThan: "12.*"}` for end-of-life major lines and concrete bounds for maintained ones. The CVE specification reads `*` as infinity within the ordering, so `[1.0.0, 2.*)` holds 1.x and 2.x. | CVE-2024-27980, CVE-2025-23166, CVE-2026-21637; CVE version specification. | Wildcard upper bounds cannot be evaluated (section 4.3). Maintained Node lines are not touched by this. |
| CNA and CPE names differ for most products the endpoint is for: `nodejs:node.js` against `nodejs` / `node` and `nodejs` / `nodejs`, `php:php` against `PHP Group` / `PHP`, `f5:nginx` against `F5` / `NGINX Open Source`, `python:python` against `Python Software Foundation` / `CPython`. Spellings vary within one vendor: `.NET 6.0`, `.NET 9.0 runtime`, `nginx` / `nginx`. | CVE records (CVE-2025-27210, CVE-2026-70007, CVE-2023-21538, CVE-2017-7529) and NVD criteria. | Comparing names directly finds almost nothing, and a table cannot be proved complete (section 4.5). |
| `cve_cna_affected` holds only the highest-priority source's copy. MITRE's array replaces NVD's relay of it, even when the two differ. | `internal/merge/resolve.go`, `resolveCNAAffected`. | Evidence the corpus holds can be absent from the table (section 4.3). |
| Some CNA records name a package: `pkg:npm/fastify` on CVE-2026-107832, which no package feed in the golden data has. | Golden NVD page. 1 of 67 entries in the golden MITRE archive has `packageURL`. `ParseCNAAffected` drops the field. | A package-form lookup would miss it (section 4.6). |
| No index serves any of the three lookups. | Query plans (section 9). | One migration adds three indexes. |
| The NVD cursor does not say when the first walk finished. | `internal/feed/nvd/adapter.go`, `computeNextCursor`. | The cursor gains a field (section 5). |

## 3. Inputs

### 3.1 Request

```json
{
  "items": [
    {"id": "runner-node", "cpe": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "version": "24.22.0"},
    {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
    {"purl": "pkg:deb/ubuntu/php8.5@8.5.4-0ubuntu1.4?distro=ubuntu-26.04"}
  ]
}
```

Each item holds exactly one of three forms. `id` is optional, is at most 128 characters, and is echoed back.

### 3.2 Package forms

`ecosystem` must pass `ecosystem.Valid`: exact OSV names, as elsewhere in the API. The stored row's `package_name` is compared after `ecosystem.FoldPackageName`, the same folding merge and the watchlist use.

A distro ecosystem must name a release. `Debian` alone is refused with `ecosystem_release_required`, because the batch design's "bare name matches every release" is right for an alert rule and meaningless for one exact version. `internal/version` accepts a bare `Debian` today, so the check is here.

**purl mapping**, parsed with `packageurl-go` (section 14):

| purl type | Ecosystem | Name |
|---|---|---|
| `npm` | `npm` | `@scope/name` or `name` |
| `pypi` | `PyPI` | `name` |
| `golang` | `Go` | `namespace/name` (`stdlib` stays `stdlib`) |
| `maven` | `Maven` | `group:artifact` |
| `cargo`, `gem`, `nuget`, `pub` | `crates.io`, `RubyGems`, `NuGet`, `Pub` | `name` |
| `hex` with no namespace | `Hex` | `name` |
| `composer` | `Packagist` | `vendor/name` |
| `deb` | from namespace and `distro` | `name` |
| `apk` | `Alpine:v<major>.<minor>` from `distro` | `name` |
| anything else, including `rpm` | refused: `unsupported_purl_type` | |

Red Hat's OSV strings carry a repository stream (`Red Hat:enterprise_linux:8::appstream`) that a purl does not hold, so `rpm` must use the `ecosystem` form.

A purl can name a package the public registry does not hold, and mapping it to the public name would answer for a different package. A `hex` namespace is a private organisation, so it is refused with `unsupported_purl_namespace`, as is a namespace on any type whose row above has none. A `repository_url` qualifier is refused with `unsupported_repository`, except that a `composer` purl naming `packages.drupal.org` (with or without the path `/8`) maps to `Packagist:https://packages.drupal.org/8`, the ecosystem OSV files Drupal's contributed modules under. In a request, `download_url` and `vcs_url` are refused the same way. A stored CNA `packageURL` with either of them keeps its key (section 4.6), because CNA data can only condemn a version.

**A purl identifies a distro release through its `distro` qualifier:**

| `distro` value | Ecosystem | Source of the form |
|---|---|---|
| `ubuntu-26.04` | `Ubuntu:26.04:LTS` | Trivy writes `<family>-<release>` |
| `ubuntu-25.10` | `Ubuntu:25.10` | `:LTS` is added for an even year with month 04 |
| `debian-13`, `debian-13.1` | `Debian:13` | Point release dropped |
| `3.20.3`, `alpine-3.20` (type `apk`) | `Alpine:v3.20` | Trivy writes the plain release; patch level dropped |
| `trixie`, `resolute` and similar | Looked up in a short table of current releases | OSV's own purls and the purl specification's examples use codenames |
| missing or not recognised | refused: `distro_required`, `distro_not_recognised` | |
| names a different distribution from the purl namespace | refused: `conflicting_distro` | `pkg:deb/ubuntu/...?distro=debian-13` has no single answer |

Ubuntu Pro streams (`Ubuntu:Pro:24.04:LTS`) are not supported in purl form, as a deliberate restriction. OSV writes them as `distro=esm-infra/focal` and similar, which is refused with `distro_not_recognised`, and the `ecosystem` form names them directly. For `deb`, an `epoch` qualifier must be digits, and is prepended to the version when the version has none. Leaving it off sorts the version too low, and a range without an epoch can then wrongly clear or condemn it. A version that carries a different epoch from the qualifier is refused with `conflicting_version`. A purl with no version is refused with `version_required`. Qualifiers other than `distro`, `epoch`, `repository_url`, `download_url` and `vcs_url` are ignored, and a purl with a subpath is refused with `invalid_purl`.

### 3.3 CPE form

`cpe` must be a CPE 2.3 formatted string with `part`, `vendor` and `product` set to literal values. It is lower-cased to match `cpe_normalized`, which the NVD adapter also lower-cases. The version comes from `version`, or from the CPE's own version component. If both are given and differ, the item is refused with `conflicting_version`. Only `part:vendor:product` selects rows. The other attributes do not narrow the lookup (section 4.2).

(amended 2026-11-12 after the PR review.) An item's update component other than `*`, `-` or empty (`rc1`, `sp2`) names a version other than the release, so it is joined to the version with `-` (`22.0.0:rc1` is compared as `22.0.0-rc1`). That is not dotted numbers, so the item answers `invalid_version` instead of being compared as the release, which a pre-release would wrongly clear. Vendor and product may hold, unescaped, only letters, digits, `.`, `-`, `_`, `*` and `?`, as CPE 2.3 requires; any other character must be escaped (`notepad\+\+`, as NVD stores it), and an item that does not escape it is refused with `invalid_cpe`, because it would match no row and read as nothing known.

One leading `v` or `V` before a digit is removed from a CPE-form version, because `node --version` prints `v24.22.0` and `version.CheckNumeric` accepts only digits and dots. Package ecosystems need no such step: their syntax rules already accept `v` where the ecosystem uses it. The response's `component.version` is the version as compared. No other rewriting is done: `go1.26.0` in the `Go` ecosystem answers `invalid_version`, which tells the caller what to fix.

### 3.4 Limits and errors

| Limit | Value | Reason |
|---|---|---|
| Items per request | 500 | A weekly run is a few hundred distinct components. |
| `purl` | 1,024 characters | |
| `cpe`, `name` | 512 characters | |
| `version` | 256 characters | Matches `internal/version`'s `maxVersionLen`. |
| `id` | 128 characters | |

An item holds one form, so the longest is a `purl` with an `id`, about 1.2 KB of JSON. At these limits a request of plain text is at most about 600 KB, so the global 1 MiB limit (`middleware.RequestSize`) does not refuse a request that respects the item cap. A value written mostly as JSON `\u` escapes could reach it, and gets the 413 below.

| Problem | Result |
|---|---|
| Body over 1 MiB | 413 |
| Malformed JSON | 400 |
| `items` missing, empty or over the cap | 422 |
| One item invalid | 200. That item has `status: "invalid"` and an `error`; the others are answered. |
| One item over its row limit (section 9) | 200. That item is `cannot_evaluate`, reason `too_many_candidates`; the others are answered. |
| Request over its row or byte limit (section 9) | 422 with `candidate_limit_exceeded`. The caller splits the request. |
| All check slots in use (section 9) | 503 with `Retry-After`. Nothing was read. |
| 30-second limit reached | 503. No partial answer, because a partial read cannot say which items lost rows. |

The watchlist replace endpoint fails a whole request for one bad item because it writes. This endpoint is read-only, and one malformed component should not cost a script the other 499 answers.

## 4. Verdicts

### 4.1 Package ranges

Rows come from `cve_affected_packages`, matched on the exact ecosystem and folded name.

| Row | Outcome for the version |
|---|---|
| `range_type = GIT` | Ignored if the advisory has any other row for this component. If it has only `GIT` rows, cannot evaluate. |
| `SEMVER` type in an ecosystem whose native order is not SemVer | Compared as SemVer, through a new `version.CheckSemver`. A version SemVer cannot read is cannot evaluate. |
| Ecosystem with no comparator (`Root:*`, `SwiftURL`, `GitHub Actions` and others) | Cannot evaluate. |
| No bounds, or empty `introduced` | Cannot evaluate. `version.Check` reports `ErrInvalidRange`. |
| Anything else | `version.Check`. |

**Combining rows for one advisory** (the third rule of the batch design):

- **Affected** if any row reports Affected.
- **Not affected** only if at least one row reported Not affected and none reported cannot evaluate.
- **Cannot evaluate** otherwise.

**Several fixes under one `introduced`.** The OSV adapter turns `[{introduced: 0}, {fixed: A}, {fixed: B}]` into `(0, A)` and `("", B)`. The second row answers cannot evaluate, so a version below A is Affected with no fix claimed, and a version at or above A is cannot evaluate. In the golden archive this shape occurs in five `Root:*` records and two `GIT` ranges. `Root:*` has no comparator, so those answers are cannot evaluate anyway. I recommend leaving this as it is: repairing the adapter would invent a meaning for a shape the OSV schema does not define. Section 13 measures whether it occurs in ecosystems that can be compared.

### 4.2 NVD CPE ranges

Rows come from `cve_cpe_matches` with `vulnerable = true`. Comparison is `version.CheckProduct`: the item version must be dotted numbers, because a product has no ecosystem to define its order; bounds that are dotted numbers compare as `version.CheckNumeric` does, and other bounds by their leading dotted numbers where that decides (below).

| Row | `version.Range` |
|---|---|
| Version component `*` with any `versionStart*` or `versionEnd*` | `Introduced` = start, or `0` if none. `Fixed` = `versionEndExcluding`. `LastAffected` = `versionEndIncluding`. |
| `versionStartExcluding` | Stored as an inclusive `Introduced`, as the batch design does for GHSA: that one version reports affected. |
| A literal version component and no range | `Introduced` and `LastAffected` both that version. |
| Version component `*` with no bounds, or `-` | Cannot evaluate, reason `no_version_bounds`. The requirement names "missing range" as a cannot-evaluate case. |

**Two known over-reports, both accepted because they fail towards "affected":**

- Rows are matched on `part:vendor:product`, so a row narrowed by `update`, `sw_edition` or `target_sw` still applies. For example, `microsoft:.net:11.0.0:preview1` reports the release `11.0.0` as affected.
- `cve_cpe_matches` does not keep NVD's AND/OR configuration tree, so "A only when running on B" reports as affected on any platform.

A version that is not dotted numbers, such as `1.24rc1` or `8.5.4-0ubuntu1.4` given in CPE form, is cannot evaluate.

**Bounds that are not dotted numbers** (amended 2026-11-10 after the Phase 4 measurement; Sam's decision). Old NVD analysis names exact releases such as `php:2.0b10` and bounds such as OpenSSL's `1.0.2zf`. Read strictly, each such row is `invalid_range`, and one old CVE then holds every version of the product at cannot evaluate: on the partial ingest this held all Node, PHP, OpenSSL and PostgreSQL items there. When the item version is dotted numbers and a bound is not, the bound is compared by its leading dotted number part, and only where that settles the order:

- The bound splits into its leading dotted numbers (`1.0.2` in `1.0.2zf`, `2.0` in `2.0b10`) and the rest. These bounds are not compared: one with no leading digit; one whose rest starts with `:` or `!` (escaped or not, an epoch as in `1:2.0` or `1!2.0`); one holding an unescaped `*` or `?`, which CPE 2.3 reads as a wildcard (`1*` matches `10.0`); and one holding `%`, a URI-encoded character (`1%3a2.4` is an epoch).
- The item version and the bound are compared component by component over the components both leading parts have, each by its numeric value. The first difference decides the order: `8.4.14` is above `2.0b10`, and `3.5.4` is above `1.0.2zf`. With no difference there, the order is not decided: `1.0.2` against `1.0.2zf`, `1.0.2.5` against `1.0.2zf`. Two identical bound strings are equal.
- When the range's two bounds have a decided order, the row is read as an ordinary range, and any comparison of the version with a bound that is not decided makes the row cannot evaluate, reason `invalid_range`. A decided inverted or empty range (`[1.0b1, 1.0b1)`) is `invalid_range`, as for numeric bounds. An exact release such as `2.0b10` is the range from `2.0b10` to `2.0b10` inclusive.
- When the two bounds' order is not decided (`[1.0.2, 1.0.2zf)`), the row answers Not affected only when the version is decided below both bounds or above both, which holds whichever way the range runs. Otherwise it is cannot evaluate, reason `invalid_range`, including a version decided between the two (`1.0.1` in `[1.0, 1.0.2zf)`), because the range might run the other way.
- Rows whose bounds are all dotted numbers are read as before. An item version that is not dotted numbers is still cannot evaluate, reason `invalid_version`.

A suffix never moves a version past a different leading number in any version scheme this applies to (pre-releases, letter releases, `-rc1`, `(55)se`), except an epoch, which is excluded. A fixed bound that is not dotted numbers gives no `fixed_version`, because `NumericOrder` cannot order it (section 7). CNA versions keep their own rules (section 4.3); this applies to NVD rows only.

**Rows below the version are not read** (amended 2026-11-10; Sam's decision). The lookup read every vulnerable row of a product for every item version. On the partial ingest `o:linux:linux_kernel` has 82,061 such rows, about 90% of them exact 2.6.x releases from 2004 to 2014, so every kernel item passed the 50,000-row limit and answered `too_many_candidates`. A publication-date cutoff was considered and rejected: 7 kernel CVEs from before 2015 have rows with no bounds, which hold an item at cannot evaluate, and dropping them could give a wrong "not affected". The lookup instead leaves out rows that cannot matter to the item's version:

- **The rule** (`version.ProductRangeBelow`). A row's range lies wholly below a version when it has exactly one upper bound, that bound follows `Introduced` (decided above it, or the identical text with an inclusive bound), and the bound is decided below the version. "Decided" is the leading-number decision above, taken only between plain bounds: at most 256 bytes, starting with a digit, and holding none of `%`, `*`, `?`, `\`, `:` and `!`. `CheckProduct` answers Not affected on such a row for that version and for every dotted-number version at or above it.
- **The floor.** A request has one CPE key for each product, as before, so every item of a product shares one read. The key carries a floor: the lowest dotted-number version among the request's items of that product, and none when no item's version is dotted numbers. The floor is at or below each dotted-number item version, so a row below the floor is below every one of them. An item version that is not dotted numbers (`6.8.0-45-generic`) can be compared with no row, so it does not lower the floor: every advisory with NVD rows, read or left out, answers cannot evaluate with reason `invalid_version` for it, whichever row comes first. A first form gave each item its own key and floor (two components of its version); it read the product once per floor, and a request of many versions of one product took seconds or passed the 200,000-row limit, so it was replaced the same day.
- **What the lookup returns.** For a key with a floor: every row the rule does not report, and for each CVE with reported rows one row holding their count. A counted CVE is still NVD-analysed: its counted rows are compared rows that answer Not affected, so step 4 of section 4.4 applies and the CVE is not read as unanalysed (`cna_cannot_clear`). It is counted in `counts` (`not_affected`, or `retracted` by its status) as before, and its counted rows still count towards its 1,000-range limit.
- **Kept, because the rule cannot reason about them or they can still matter:** a row with no bounds or with `-`; a literal version component with bounds; two start bounds or two end bounds; a row with no upper bound; an inverted or empty range, and one whose bounds have no decided order; any bound the rule does not call plain (an epoch, a wildcard, an encoded or escaped character, no leading digit); a CPE that is not 13 components; a row whose range contains the version or ends at it; and every row above the version.
- **Why no answer changes.** The verdict of section 4.1 needs only that a left-out row answers Not affected, which the rule guarantees. Fix reporting (section 7) checks each candidate against every range of the advisory, and a left-out range is no longer among them. That cannot change `fixed_version`: a candidate from an NVD row is the upper bound of a range that contains the version, so it is above the version; a candidate from a CNA entry is above the version in that entry's own order, and for dotted numbers none of the CNA orders (`semver`, `python`, `maven`, `rpm`, `custom`) places a version below one that dotted-number order places above it (tested); a candidate that is not dotted numbers gives no fix with or without the row. A left-out row answers Not affected for every such candidate. Rows above the version are kept for this reason: `[2.0, 3.0)` rejects the candidate `2.0` of `[1.0, 2.0)`.
- **What it does not help, and what now depends on the request.** Only rows below the lowest version asked are left out. A request that asks a product's old version beside its new ones, or one version that is not dotted numbers, reads as many rows as before for that product, and if that passes the 50,000-row limit every item of the product answers `too_many_candidates`, as all of them did before this rule. So an item of a large product can be answered in one request and refused in another. The verdicts it gets when answered never differ, and no request reads more rows than it did before the rule: stored rows and CVE counts share the key's `LIMIT`. Tests evaluate the same requests from the filtered and unfiltered rows, in `internal/check` over every row shape alone and in pairs, and in `internal/store` through both forms of the statement, and require equal results.

### 4.3 CNA `affected[]`

**Rule: CNA data can report Affected and can name a fix. It can never report Not affected.** Section 2 has the real records behind this.

Comparator, from `versionType`:

| `versionType` | Comparator |
|---|---|
| `semver` | SemVer rule (`npm` syntax gate) |
| `python` | PEP 440 |
| `maven` | Maven |
| `rpm` | RPM |
| `custom` or absent | `CheckNumeric` |
| `git` or anything else | Not comparable |

Bounds are normalised first. A wildcard lower bound `8.1.*` becomes `8.1`. A free-text `version` such as `>= 20.0.0, <= 20.10.27` (common in GitHub-issued records, for example CVE-2024-41110 for moby) is read with the GHSA range grammar, which moves from `internal/feed/ghsa` to `internal/version`.

**Bounds with a suffix** (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction). An entry with no `changes`, `versionType` `custom` or absent, and one finite upper bound, whose bounds are dotted numbers or a number followed directly by a suffix (`1.1.1t`, `1.0.2zf`, `2.0b10`: no whitespace, none of `, ; / ( ) < > = & |`, letters after at most one separator, no epoch, wildcard, escape or `%`), with at least one such suffix, is compared by the leading-number rule of section 4.2 (`version.CheckProduct`). Where that rule decides the version is outside the entry, the entry says nothing about it (No statement), instead of Indeterminate for every version at or above its start. A version the rule places inside, or cannot place, keeps the entry Indeterminate, and an inverted range stays Indeterminate. The rule never makes a CNA entry Affected or Not affected. `lessThan: "2.0.50727.8987 AND 4.7.4150.0"` does not match the suffix form and stays Indeterminate.

**No version information** is an entry whose `version` is absent or a sentinel (`unspecified`, `n/a`, `unknown`, `*`) with no upper bound and no `changes[]`, or whose `versionType` is `git`, as commit ranges are set aside in section 4.1. Everything else is read as segments.

**Segments.** `changes[]` is sorted by `at` under the entry's comparator, as the CVE schema requires of clients. If the comparator cannot read an `at`, the entry has no reliable segments and is Indeterminate for every version at or above its lower bound, or for every version if the lower bound cannot be read either. Otherwise the first segment runs from `version` with the entry's `status`, and each change starts a segment at its `at` with its `status`. Each segment includes its start and stops before the next start. The last stops at the upper bound, which it includes for `lessThanOrEqual`. An entry with no `changes[]` is one segment. Each segment is judged on its own boundaries, so unreadable outer bounds do not spoil a readable inner segment.

The first row that applies gives the result:

| Version position | Result |
|---|---|
| Inside a segment whose two boundaries can be read and whose status is `affected` | **Affected.** Fix candidate: the start of the next segment if its status is `unaffected`, otherwise `lessThan` if this is the last segment. |
| Inside a segment whose two boundaries can be read and whose status is `unknown` | Indeterminate. |
| Equal to the start of a later `unaffected` segment | No statement. |
| Inside a later `unaffected` segment, above its start | Indeterminate. A step to `unaffected` is the shape that wrongly clears nginx 1.27.0. |
| Inside a first segment whose status is `unaffected` | No statement. |
| Last segment ends at a wildcard: at or above its start, and below the end of the line it names, so `[1.0.0, 2.*)` runs through every 2.x | Indeterminate. Read literally this is Affected with no fix, and such records would then report a patched version as affected for good. |
| Could be inside a segment with a boundary the comparator cannot read, such as lower bound `1.0rc1` under `custom`, or free text like `0.5.6 - 1.13.2`, except a first `unaffected` segment, which says nothing about the version whether it is inside or not | Indeterminate. |
| Outside every segment | No statement. |

`defaultStatus` of any value is No statement. Over all of a product's entries the strongest result wins: Affected, then Indeterminate, then No version information, then No statement. With no other source for the advisory, Affected stands and anything else is cannot evaluate, reason `cna_cannot_clear`. A CVE whose only data is a CNA record therefore answers Affected or cannot evaluate, never Not affected.

**All copies are read.** `resolveCNAAffected` changes to store the distinct entries of every source, rather than the highest-priority source's alone. The cost is on the conservative side: a stale copy can report Affected or cannot evaluate for a version a newer copy has corrected, and can hold back a fix, but it cannot produce a clean answer. A newer copy is never hidden. The field is not a `material_hash` input, so no alert fires because of this. `GET /cves/{id}` lists every stored row, so it shows both copies.

### 4.4 When NVD and CNA both have data

For a CPE-form item and one advisory:

1. Affected if an NVD row or a CNA entry reports Affected.
2. Cannot evaluate if any NVD row answers cannot evaluate.
3. Cannot evaluate, reason `cna_indeterminate`, if a CNA entry is Indeterminate.
4. Not affected if NVD has at least one comparable row and all report Not affected.
5. With no NVD rows, the CNA result of section 4.3 stands.

This is the batch design's third rule, with one reading made explicit: a CNA entry with no version information is not a range, so it does not stop step 4. It says a product is affected and states no version, and NVD's rows are then the only version statement that exists. Without this reading, one old `unspecified` entry would keep a long-lived product unanswered for good.

Worked examples, real records:

| Version | NVD | CNA | Result |
|---|---|---|---|
| Node 24.22.0, CVE-2026-111497 | `[23.0.0, 24.22.1)` contains it | Names Google Brotli, not Node | Affected, fixed 24.22.1 |
| Node 24.22.1, same CVE | Outside every range | None | Not affected |
| nginx 1.27.0, CVE-2024-7347 | Marks it vulnerable | Above the first change: Indeterminate | Affected, from NVD |
| Log4j 2.14.0, CVE-2021-44228, CNA row alone | Not used | Inside the segment that steps to `affected` at 2.13.0 | Affected, fixed 2.15.0 |
| Node 12.22.12, CVE-2024-27980 | Outside every range | `12.0` to `12.*`: Indeterminate | Cannot evaluate, `cna_indeterminate` |
| Node 26.4.0, CVE-2026-56847 | `[26.0.0, 26.5.0]` contains it | No statement | Affected, no fix claimed (the upper bound is inclusive) |
| Same, before NVD analyses it | None | No statement | Cannot evaluate, `cna_cannot_clear` |

### 4.5 Finding CNA rows for a CPE

The CPE's own vendor and product (with `_` read as a space) are always looked up, which finds `openssl:openssl` and `nginx:nginx`. A small table in code adds further CNA names, compared in lower case. It is seeded with the products this endpoint exists for, from the real records in section 2. A product name can be exact or a prefix.

| CPE | CNA vendor and product | Name fragment |
|---|---|---|
| `nodejs:node.js`, `nodejs:nodejs` | `nodejs` / `node`, `nodejs` / `nodejs` | `node` |
| `php:php` | `php group` / `php` | `php` |
| `f5:nginx`, `nginx:nginx`, `f5:nginx_open_source` | `f5` / `nginx open source`, `f5` / `nginx` | `nginx` |
| `microsoft:.net`, `microsoft:.net_core` | `microsoft` / prefix `.net ` (so `.NET 6.0`, `.NET 9.0 runtime` and later majors) | `.net` |
| `postgresql:postgresql` | `n/a` / `postgresql` | `postgresql` |
| `python:python` | `python software foundation` / `cpython` | `python` |

Amended 2026-11-14 by MATCH-2, which made alert rules read this table (`dev/plans/2026-11-13-product-match-rules-design.md` section 3.4, product names shared with the version check, and section 5.1, the other-product test): the Node row's CNA names gain `node.js` / `node.js` and `the node.js project` / `node.js`, and the word boundary after an other-product prefix (below) is any character that is not an ASCII letter or digit. Neither changes a stored answer on the kept ingest: the 19 CNA rows under the two new Node names are all on CVEs NVD has analysed under `nodejs:node.js`, and no Microsoft product name has a non-ASCII character after a `.NET Framework` prefix.

CPE spellings added to the table (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction): NVD files Node 0.6 to 0.10 under `nodejs:nodejs` (3 CVEs), and recent nginx CVEs under `f5:nginx_open_source` (45 vulnerable rows, 26 CVEs; 25 of the 27 nginx advisories that answered `cna_cannot_clear` at `1.31.7` have NVD rows there). Every CPE spelling of a table row reads the CNA names of every spelling in the row, not only its own, so `nodejs:nodejs` finds a CNA entry named `nodejs` / `node.js` and `microsoft:.net` one named `.NET Core`. Not added: `microsoft:.net_sdk` and `.net_core_sdk` (SDK-numbered bounds; section 4.7's SDK rule), `nodejs:undici`, `f5:nginx_plus`, `microsoft:.net_framework`, `microsoft:asp.net_core`.

**Other products** (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction). Some CNA products a name or a nearby name of a CPE finds are other products. For `microsoft:.net` and `.net_core`: products starting `.net framework` or `microsoft .net framework` (the .NET Framework, whose versions are 2.x to 4.x; Microsoft lists a `.NET x.0` entry beside it when both are affected, and `.NET Framework 4.8` also starts with the `.net ` prefix), and `OpenAPI.NET`, a separate library. For `openssl:openssl`: `OpenSSL extension of Ruby (Git trunk)`, which NVD files as `ruby-lang:ruby`. Such a row is neither a name row nor a nearby row for that CPE. A prefix ends at a word boundary: `.NET FrameworkExtensions` is not the .NET Framework. Not listed, so they still block: ASP.NET Core and the `Microsoft.NetCore.App.Runtime.*` and `Microsoft.AspNetCore.App.Runtime.*` packages (they ship inside the SDK and shared runtime), `Microsoft / .NET-SDK`, NGINX Plus, NGINX JavaScript, NGINX Ingress Controller and NGINX Gateway Fabric. On the complete ingest the 48 `cna_name_uncertain` advisories came from the .NET Framework (16 CVEs, 12 of them with a direct `.NET x.0` entry too), ASP.NET Core (8), OpenAPI.NET (2), the runtime packages (2), PTC's `.NET-SDK` (2), NGINX Plus beside NGINX Open Source (6), the three NGINX components (11) and Ruby's OpenSSL extension (1).

**A product with no CNA name cannot be cleared.** With no table entry and no direct match, a CVE NVD has not analysed cannot be seen at all. An answer that would be `not_affected` becomes `cannot_evaluate`, reason `cna_product_not_mapped` (section 4.7), and `no_advisory_found` carries the same name as a warning. A status-keyed script would miss a warning, which is the reason a distro lookup with no rows is not `no_advisory_found` either.

**A table cannot be proved complete, so nearby names block too.** Each product has a vendor and a name fragment: the table's, or for a direct match the CPE's own. A CNA row under that vendor whose product contains the fragment, on a CVE with no `cve_cpe_matches` row for the CPE's own vendor, and which the lookups above did not use, makes that CVE an advisory answering cannot evaluate, reason `cna_name_uncertain`. A row for an unrelated product does not count as analysis of this vendor. A row for the vendor's other product does, which is what stops `Microsoft .NET Framework 4.8` holding back a .NET check for good. Its versions are not compared, because the product is not known to be this one. This lasts only until NVD analyses the CVE for that vendor.

**What remains unseen.** A CVE that NVD has not analysed and whose CNA record uses another vendor spelling, or a product name without the fragment, or no product at all; and a CVE where NVD has analysed another product of the same vendor and missed this one. `not_affected` therefore means "not in any analysed or CNA-named advisory we hold". The API description says so, and no flag can close this gap.

### 4.6 CNA rows for package items

`cve_cna_affected` gains `package_key`, computed by `ParseCNAAffected` from `packageURL` through the same purl mapping as a request (section 3.2, moved to `internal/ecosystem` so both can call it): `<ecosystem>/<ecosystem.FoldPackageName(name)>`. A URL that mapping refuses, such as one with a `repository_url` other than Drupal's or a private namespace, gets no key, because it may be a different package from the public one. A package item looks up the key for its ecosystem and name, and matching rows are read by section 4.3. Section 4.4 applies with the package rows in place of NVD's. So `npm` / `fastify` `5.12.3` answers Affected with fix `5.12.6` from the CNA alone. `packageName` and `collectionURL` are not used, because they need a table of registry URLs.

Distro items do not use this: the CNA describes the upstream package, not the distro's build of it.

### 4.7 Item status

Advisories that report Not affected are counted, not listed. That is what "`24.22.1` returns nothing for it" means.

The roll-up was changed after the go/no-go run (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction): every current release of the six products answered `cannot_evaluate` with no advisory Affected, so `cannot_evaluate` no longer told a caller whether the check had worked. `unresolved` now separates "the data leaves advisories unresolved" from "the check could not be completed". Each rule can only move an item away from `not_affected`.

| Condition, checked in order | `status` |
|---|---|
| Input invalid | `invalid` |
| More candidate rows than the per-item limit | `cannot_evaluate`, reason `too_many_candidates`, with no advisories listed. The rows read are not all of them, so neither a verdict nor a fix can be trusted. |
| Any advisory Affected | `affected` (true even on incomplete data) |
| An advisory was found, and the item's own order cannot read its version (a CPE version that is not dotted numbers; a package version the ecosystem's order refuses) | `cannot_evaluate`, reason `invalid_version` |
| An advisory was found, the item's ecosystem has no order, and an advisory failed with `unknown_version_scheme` | `cannot_evaluate`, reason `unknown_version_scheme` |
| An advisory was found, and the item is a `.NET` product (the name table's .NET row) whose version has a third component of 100 or more | `cannot_evaluate`, reason `sdk_version_not_comparable` |
| An advisory was found, and a row of any advisory failed with `invalid_version` | `cannot_evaluate`, reason null; the advisory carries `invalid_version` |
| An advisory is over the per-advisory range limit | `cannot_evaluate`, reason `too_many_ranges` |
| An advisory failed for a reason the version package does not classify (unreachable today; logged at error level) | `cannot_evaluate`, reason `evaluation_failed` |
| Data incomplete, with or without advisories | `cannot_evaluate`, reason `data_incomplete` |
| An Ubuntu Pro sub-stream item (section 6), with or without advisories | `cannot_evaluate`, reason `distro_stream_incomplete` |
| Advisories found, CPE item with no CNA name | `cannot_evaluate`, reason `cna_product_not_mapped` |
| Any advisory cannot evaluate | `unresolved` |
| Advisories found, all Not affected, in a distro whose feed lists issued fixes only (section 6; amended 2026-11-13, Sam's decision) | `unresolved`, reason `distro_lists_fixes_only` |
| Advisories found, all Not affected | `not_affected` |
| No advisories, distro ecosystem | `cannot_evaluate`, reason `distro_package_not_found` |
| No advisories | `no_advisory_found`, with the `cna_product_not_mapped` warning for a CPE with no CNA name |

"An advisory was found" means an advisory that is not retracted; with none, the version rules do not apply and the rows from `data_incomplete` down decide. The failure flags (`invalid_version` and `unknown_version_scheme` from any row, both kept, `too_many_ranges`, `evaluation_failed`) are kept per advisory apart from the first failing row's reason. An advisory that cannot be evaluated then shows the failure that decides its item, in this order: `too_many_ranges`, `evaluation_failed`, `unknown_version_scheme`, `invalid_version`, then its own reason; so an advisory over the range limit keeps `too_many_ranges` over the nearby-name rule, and a row's `invalid_version` is shown even when an earlier row was `invalid_range`. Only `not_affected` clears a version. `unresolved` is defined as "no advisory was established as affected, and the data leaves one or more advisories unresolved for this version" and is never described as clean.

A CPE item with no CNA name and no advisory stays `no_advisory_found` with the warning: `no_advisory_found` says only that no matching advisory was found in the searched data, an unmapped name does not undermine that, and a block there could never be lifted for a product that has no CVE. A package item with no rows answers the same way.

The item's `reason` is set only when one of the item-level rows above produced the status. When the status comes from an advisory that answered cannot evaluate, the item's `reason` is null and each listed advisory carries its own. `counts.cannot_evaluate_by_reason` counts every advisory that cannot be evaluated under its one reason, before the listing limit, so its values sum to `counts.cannot_evaluate`.

**.NET SDK numbers.** NVD and Microsoft state .NET runtime versions (`10.0.15`); on the complete ingest no vulnerable `microsoft:.net` or `.net_core` row on any line has an SDK-numbered bound (third component 100 or more). An SDK version such as `10.0.404` is above every runtime bound of its line, so runtime ranges would clear it although the SDK ships an affected runtime. The rule above refuses to clear it; an advisory that reports it Affected still makes it `affected`. SDKs before 2.1.300 used numbers below 100 and are not detected. A runtime-numbered item inside a CNA's SDK-numbered range reports Affected and stays so after patching; that fails towards Affected and is not changed here. A `.NET` item checks the .NET runtime; ASP.NET Core is checked under its own CPE, `microsoft:asp.net_core`, where NVD files 41 CVEs.

## 5. "No advisory found" is not "not affected"

`no_advisory_found` means the corpus has no record naming this component. Consumers must treat it as "nothing known", and the MCP tool description and CLI output must say so. It is a distinct status even when data is complete, because a product can simply be absent from every feed.

**`data_complete`** is true when every feed an item depends on has finished a full walk:

| Item form | Feeds | Read from `feed_sync_state.cursor_json` |
|---|---|---|
| Package, distro ecosystem | `osv` | OSV `LastModified` non-zero. GHSA has no distro records, so it cannot make these answers more or less complete. |
| Package, any other ecosystem | `ghsa`, `osv` and `nvd` | GHSA `Since` non-empty; OSV `LastModified` non-zero (batch design section 9); NVD `caught_up`, for the CNA package rows of section 4.6 |
| CPE | `nvd` | New field `caught_up` (below) |

Only OSV and GHSA write `cve_affected_packages`, and distro items do not use CNA rows, so no other feed bears on a distro item. A feed an operator never runs stays incomplete, which is correct: the `feeds` list in the response names it.

NVD needs its own signal, because the cursor looks the same at every stage. `computeNextCursor` will set `CaughtUp: true` on the cursor it returns with `LastPage`, and every later cursor carries it forward. Clearing the cursor to refill resets it, which is correct. MITRE is not required, because NVD relays the CNA record (262 of 262 real records matched when this was measured for DATA-2).

**Stale feeds** count as incomplete: a feed with no successful run for 7 days reports `complete: false`. This covers paused feeds and long outages, when "not affected" would mean "not affected as of two weeks ago". It goes one step beyond the batch design's "walk finished" definition and is a decision for Sam (section 15).

Cursors, candidate rows, statuses and enrichment are all read in one `REPEATABLE READ`, read-only snapshot. Reading them under the default `READ COMMITTED` would let a merge that commits between two statements combine old NVD rows with new CNA rows, and that mixture can clear a version neither committed state cleared.

"Complete" means the walk finished. It does not mean every record parsed, because adapters log and skip unreadable records.

## 6. Distro answers without DATA-3

**Recommendation: ship without DATA-3.** The endpoint looks up by package, and the package rows already exist under each distro advisory's own ID. Real data for the acceptance example:

```
Ubuntu:26.04:LTS / php8.5, version 8.5.4-0ubuntu1.4
  UBUNTU-CVE-2026-109618  fixed 8.5.4-0ubuntu1.5
  UBUNTU-CVE-2026-109619  fixed 8.5.4-0ubuntu1.5
  USN-8948-1              fixed 8.5.4-0ubuntu1.5
```

The response returns `advisory_id` (the stored record, usable with `GET /cves/{id}`) and `cve_ids`, an array because one record can cover several CVEs. `cve_ids` holds `advisory_id` for a `CVE-` record, the ID's own CVE for `UBUNTU-CVE-*`, `DEBIAN-CVE-*` and `ALPINE-CVE-*` (each covers one CVE by construction; 259 of 259 real Debian and Ubuntu records checked agree with their `upstream` field, and a sample of Alpine IDs was checked in review), and is empty for `USN-*` and `DSA-*` until DATA-3 fills it, with no change to the response shape.

**Exploit data comes from the CVE, not the distro record.** `in_cisa_kev` and `epss_score` belong to the `CVE-*` row (section 2), so a read by the `cve_ids` values fills them in, in the same snapshot, and sorting uses them. Over several CVEs, `in_cisa_kev` is true if any is, and `epss_score` is the highest. Where `cve_ids` is empty, both are `null`, which means "not known", never false. `severity` and the CVSS scores stay those of the distro's own record, as the requirement for DATA-3 notes that distro records carry their own. An upstream CVE that was rejected does not remove the distro advisory: the distro record still states a fix, and leaving it fails towards "affected".

Counts are of advisory records. `USN-8948-1` and `UBUNTU-CVE-2026-109618` count as two, because without DATA-3 the server cannot say that the USN contains that CVE. The API description says "records", not "vulnerabilities".

DATA-3 would be needed first only if the endpoint had to start from a CVE ID, or had to map binary names. An agent asking "what fixes CVE-X on Ubuntu 26.04" calls this endpoint with the package and version, and reads the advisory whose `cve_ids` holds CVE-X. That needs the package name; DATA-3 would let it start from the CVE alone. Binary names are handled below.

**The acceptance example must change.** The requirement says `php` `8.5.4-0ubuntu1.4`. `php` is not a source package on Ubuntu 26.04, so no feed has it. The example that can pass names `php8.5`. Sam needs to accept this (section 15).

**Ubuntu streams** (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction). OSV publishes Ubuntu rows under the standard stream (`Ubuntu:24.04:LTS`) and under Ubuntu Pro (`Ubuntu:Pro:24.04:LTS`), and almost never under both: of 2,687,259 standard rows on releases with a Pro stream, 70 have a Pro row for the same record, package and release; and 27,145 `UBUNTU-CVE-*` records (347,410 rows) have rows under a plain Pro stream only, mostly universe packages whose fixes ship only through Ubuntu Pro and releases past standard support. Each stream alone therefore misses advisories that apply to a machine in the other. An item for a release's standard or plain Pro stream reads both streams of that release, combined by the rule of section 4.1 (Affected if any row contains the version). Every matched package range reports its stored `ecosystem`, and the advisory reports `fix_ecosystem`, the ecosystem of a matched row whose fixed bound is `fixed_version` (the item's own when several are), so a fix published only through Pro shows as `Ubuntu:Pro:<release>`. `fixed_version` must clear every range of the advisory across both streams, as section 7 requires. Of the 70 rows with both, some carry a Pro fix on a different version lineage (`docker.io-app`: standard `27.5.1-0ubuntu3~22.04.2`, Pro `26.1.3-0ubuntu1~22.04.1+esm1`), which is why neither stream suppresses the other.

**Drupal packages** (added 2026-12-22). A Composer project installs Drupal's contributed modules from `packages.drupal.org` and everything else from Packagist, and `composer.lock` names both alike (`drupal/webform`). OSV files the modules' advisories under `Packagist:https://packages.drupal.org/8`: 837 affected entries over 528 names in its Packagist archive that day, 32 of which also have rows under `Packagist`. So an item in either ecosystem reads both, as an item for an Ubuntu release reads its two streams, and `fix_ecosystem` and each matched range name the one a row came from. All of those entries' bounds are Composer versions. A version in Drupal's own numbering (`8.x-5.25`) or a development branch (`6.2.x-dev`) answers `invalid_version`: its first number is not the module's major version, so any order would be a guess.

**Ubuntu sub-streams.** `FIPS`, `FIPS-updates`, `FIPS-preview` and `Realtime` under Pro, and `Ubuntu:Nvidia-BlueField:<release>` outside it (any `Ubuntu:` ecosystem that is not a release's standard or plain Pro stream, so a new stream is covered when it first appears) list their own builds of some packages and not every advisory of their release: `Ubuntu:Pro:FIPS-updates:22.04:LTS` lists `openssl` but none of USN-8847-1, USN-8678-1 or USN-8625-1, and the Realtime streams miss about 19,000 and 15,000 of the plain streams' pairs for their packages. Their versions do not order against the plain streams' (certified builds), so a sub-stream item reads only its own stream, keeps `affected` when its rows say so, and otherwise answers `cannot_evaluate`, `distro_stream_incomplete`, with or without advisories. (Amended 2026-12-29.) A version that names a FIPS build (`1.1.1-1ubuntu2.fips.2.1~18.04.23.3`) under a plain stream is treated alike: scanners such as Trivy give it the plain release's package URL, and its version can look newer than the plain stream's fix while the FIPS stream's fix is missing (`UBUNTU-CVE-2023-5678`). It reads the plain streams, because its version does not say which FIPS stream it is from. Root.io's rebuilds of a distribution's packages (`.root.io.N`, `.aikido.N`, and on Alpine its revision, `007` and a number, as in `-r310071`) are treated alike under the distribution's ecosystem: Root.io numbers its own fixes, which OSV lists under `Root:`. Seal Security renames its packages, so they answer `distro_package_not_found`.

**Distros whose feeds list fixes only** (amended 2026-11-12 after the PR review). On the complete ingest, Red Hat, AlmaLinux, Rocky Linux, Alpine, SUSE and openSUSE store no unfixed row (a row with no `fixed` or `last_affected` bound): their OSV records are issued errata and `secfixes` entries, so a CVE the distribution has not fixed has no row. For those, a clean result means only "no published fix is missing", not that the distribution reports the package unaffected. Debian, Ubuntu and Wolfi store unfixed rows (25,830, 2,475,687 and 19,717).

(Amended 2026-11-13, Sam's decision.) Such items are never cleared: where the rows would give `not_affected`, the item answers `unresolved` with reason `distro_lists_fixes_only` (section 4.7). A version below a published fix still answers `affected`, so a missing erratum is still reported. Measured over every distro on the full ingest on 2026-11-13, the distros with no unfixed row at all are AlmaLinux, Alpine, Azure Linux, Mageia, Red Hat, Red Hat Lightwell, Rocky Linux, SUSE, TuxCare, openEuler and openSUSE. Alpaquita (2,239 of 47,841 rows), BellSoft Hardened Containers (44 of 5,690), Chainguard, Debian, Echo, MinimOS, Ubuntu and Wolfi store some. `ecosystem.ListsFixesOnly` lists the second group, so any distribution not known to record unfixed vulnerabilities, including one OSV adds later, is fixes-only. Reading Red Hat's own per-package states, which could let RHEL items earn `not_affected`, is a separate proposal (`dev/plans/2026-11-13-redhat-unfixed-package-states-proposal.md`).

**Binary names.** A caller with `dpkg-query` output has names like `php8.5-cli`, and a Debian or Ubuntu lookup with such a name finds nothing. Reporting `no_advisory_found` would read as clean to a script. So a zero-row lookup in a distro ecosystem answers `cannot_evaluate` with reason `distro_package_not_found`, and the description says to use the source package name. This also marks a real source package with no advisories as unanswered. That cost is small, because per-host distro matching stays with Trivy and few distro items will reach this endpoint.

## 7. Fix reporting

`fixed_version` is computed per advisory:

1. Candidates are the upper bounds of the ranges that report Affected for this version: package `fixed`, NVD `versionEndExcluding`, CNA `lessThan` or the start of the following `unaffected` segment. A `last_affected` bound is not a candidate, because it does not say what fixes the problem.
2. Candidates are ordered by one comparator: the ecosystem's for a package item, `CheckNumeric` for a CPE item. If any candidate cannot be read by it, such as a Python `1.1rc1` beside numeric bounds, no minimum can be established and `fixed_version` is `null`.
3. Take the lowest candidate that no range of the advisory reports as Affected or cannot evaluate, and that no CNA entry reports as Affected or Indeterminate under section 4.3.
4. If no candidate passes, `fixed_version` is `null`.

Only ranges that contain the version contribute, so a Node 24.22.0 lookup considers `24.22.1` and never `22.23.4`. When two sources disagree (fixed in 1.2.3 and in 1.2.4), both ranges contain 1.2.0, 1.2.3 is still inside the second, and 1.2.4 is returned.

**Same branch.** MATCH-1 asks for the fix on the same branch, and the data cannot always show one. A range with no lower bound gives Node 20.0.0 the fix `22.23.4`. A range with one can cross lines too: `[23.0.0, 24.22.1)` gives Node 23.1.0 the fix `24.22.1`. Release lines are specific to each product, and the corpus does not record them. The upper bound does clear the advisory, and an empty answer would hide the only upgrade the record names. So `fixed_version` is kept and `fix_major` states the one thing that can be known: `same` when the version and the fix share their leading number (after any epoch), `different` when they do not, `unknown` when either has no leading number. It does not claim a release line: PHP 8.4 to 8.5 is `same`. Where a record has one range per line, as Node and .NET do for maintained lines, the requirement's meaning holds by construction.

`fixed_version` means "the lowest version the advisory data no longer reports as affected". For 460 GHSA ranges of the form `< B` with no patch, a release at B may not exist. The stored row cannot tell those apart, so the API description uses this wording rather than promising a published fix.

## 8. Retracted records

A row joins to `cves`, and an advisory with `COALESCE(lower(cves.status), '') IN ('rejected', 'withdrawn')` is excluded from verdicts, the same test the alert paths use. This covers MITRE and NVD rejections in any case, and tombstones from a CVE whose every source row is withdrawn. A withdrawn advisory among live ones already contributes no rows (batch design section 5.3).

Excluded advisories whose rows still exist are counted in `counts.retracted`, so a caller can see that one existed. A withdrawn OSV or GHSA advisory has had its rows deleted by merge, so it cannot be found by package and is not counted. An item whose only advisories are retracted is `no_advisory_found`, in distro ecosystems too: the rows prove the package name exists, which is what `distro_package_not_found` is there to question.

## 9. Performance

One SQL statement per data source (packages, CPE rows, CNA names, CNA package keys, and CNA rows near a name), each joining `unnest` of the distinct keys in the request to its table and to `cves`, all inside the snapshot of section 5. Identical items are looked up once.

**Indexes (next free migration number, `CONCURRENTLY`, no-transaction):**

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS cve_affected_packages_check_idx
    ON cve_affected_packages (ecosystem,
        (CASE WHEN ecosystem = 'PyPI' THEN regexp_replace(lower(package_name), '[-_.]+', '-', 'g') ELSE lower(package_name) END));
-- Migration 000061 (bounded CPE and package keys) replaced the full-value key with left(..., 512).
CREATE INDEX CONCURRENTLY IF NOT EXISTS cve_cpe_matches_check_idx
    ON cve_cpe_matches ((left(cpe_normalized, 512) COLLATE "C"));
CREATE INDEX CONCURRENTLY IF NOT EXISTS cve_cna_affected_check_idx
    ON cve_cna_affected ((left(lower(vendor), 256) COLLATE "C"), (left(lower(product), 256) COLLATE "C"));
CREATE INDEX CONCURRENTLY IF NOT EXISTS cve_cna_affected_package_key_idx
    ON cve_cna_affected (package_key) WHERE package_key IS NOT NULL;
```

- The package expression is `ecosystem.FoldedNameSQL`'s output, and the query is built from that function, so the two cannot drift. A test asserts the index definition matches.
- CPE rows are found by a range on the prefix, with the collation written on both comparisons: `left(m.cpe_normalized, 512) COLLATE "C" >= k.lo COLLATE "C" AND left(m.cpe_normalized, 512) COLLATE "C" < k.hi COLLATE "C"`, for `lo = 'cpe:2.3:a:nodejs:node.js:'` and `hi = 'cpe:2.3:a:nodejs:node.js;'`. Without it, on a database that is not C-collated, the index is not used. `LIKE` with array parameters cannot use a btree. Taking the prefix as written also means escaped colons need no special handling. A CPE has no length bound, so the index holds its first 512 characters: `lo` and `hi` are cut to 512 characters the way CNA keys are cut, and the statement rechecks `starts_with(m.cpe_normalized, k.prefix)` with the whole prefix.
- CNA rows are found by `left(lower(vendor), 256) COLLATE "C" = k.v COLLATE "C"` and a range on `left(lower(product), 256) COLLATE "C"`. Lookup keys are cut to the same 256 characters, or a longer name could never match. A prefix row uses its prefix bounds. An exact name uses `[name, name || chr(1))`. Both the whole vendor and the whole product are then rechecked in the same statement, because the index holds only 256 characters. `lower(vendor)` alone does not use this index.
- CNA `vendor` and `product` can each reach 2,048 characters, and a value over the btree row limit would fail the merge of that whole CVE. `left(..., 256)` keeps the key under the limit. The migration comment on `cve_cna_affected` already records this hazard.
- `cve_cna_affected` gains a nullable `package_key text` (section 4.6), written by merge.

**Measured**, PostgreSQL 18, 700,000 `cves`, 6 million package rows, 3 million CPE rows, 420,000 CNA rows, one package with 40,000 rows:

| Lookup | Keys | Rows | Today's indexes | With index |
|---|---:|---:|---|---|
| Packages | 300 | 58,423 | 10.9 s, parallel sequential scan and external sort | 0.25 to 0.41 s, one index scan per key |
| CPE | 100 | 8,836 | 13.8 s, join filter over 2.75 million rows | 0.72 s |
| CNA, exact names | 100 | 1,244 | 278 ms | 4 ms |
| CNA, exact and prefix, a 200,000-row vendor, not C-collated | 100 | 101,029 | not measured | 0.44 to 0.55 s |
| CNA rows near a name, on CVEs with no NVD rows | 3 | 2,173 | not measured | 117 ms |

The plan was the same with a generic plan as with a custom plan. These were synthetic rows. The row counts are estimates of a full corpus, and the shape of real name distributions may differ.

Version comparison costs 5.2 µs for dpkg and 2.3 µs for numeric on the development machine, so 58,000 rows take about 0.3 s, before fix candidates are checked.

**Bounds.** Each statement reads each key through `CROSS JOIN LATERAL (... LIMIT 50001)`, still one statement per data source, with the key's position returned so rows can be attributed. The key limit stops one key from flooding memory. Measured on the same synthetic data with 300 keys, one holding 90,000 rows: 110,951 rows in 0.7 to 1.6 s, one index scan per key under a `Limit`, the same plan generic and custom, and only that key at the limit.

**The CPE lookup and rows below the version** (amended 2026-11-10; Sam's decision; rule in section 4.2). The CPE statement takes each key's floor with its prefix range. A key with no floor is read under the `LIMIT` as described above. A key with a floor reads every vulnerable row of its product once into a materialised CTE, marking each row the rule reports and keeping only its `cve_id`; it then returns the unmarked rows and, grouped by CVE, the count of the marked ones, the two together under the key's `LIMIT`, so the key returns no more rows than it would with no floor. There is one key for each product (section 4.2), so a product is read once whatever the number of versions asked of it. Neither form of the statement states a row order, and an advisory's reason (its first row that cannot be compared) and the order of its `matched_ranges` follow the order of its rows, so evaluation first sorts each advisory's CPE rows by `cpe_normalized` and then by the four bounds. The rule is stated in SQL by `version.ProductRangeBelowSQL` beside its Go form, and a store test holds the two together over every row shape, bound kind and floor. The CVE status is read by a scalar subquery per returned row, because with a join the planner chose a hash join over all of `cves` (about 80 ms).

The limits count what the lookup returns: a stored row counts one, and a CVE's counted rows count one together, towards the 50,000 of the key and of the item, and the 200,000 and 128 MiB of the request. The 1,000-range limit of an advisory counts every stored row, returned or counted.

Measured on the copy of the partial ingest (PostgreSQL 18.4, 1,215,035 CPE rows, 302,045 `cves`), `EXPLAIN (ANALYZE, BUFFERS)`, one key (one product) unless stated, JIT off, warm cache, execution time for a custom plan / a generic plan. The plan shape is the same in both modes.

| Key (floor) | Rows of the product | Before: rows, time | After: stored rows + CVE counts, time |
|---|---:|---|---|
| Kernel, floor `6.12` | 82,061 | 50,001 (limit), 81 / 24 ms | 14 + 2,050, 238 / 231 ms |
| Kernel `2.6.32` | 82,061 | 50,001 (limit), 76 / 24 ms | 34,109 + 673, 286 / 346 ms |
| Kernel, no floor (`6.8.0-45-generic`) | 82,061 | 50,001 (limit), 77 / 25 ms | 50,001 (limit), 86 / 85 ms |
| Firefox `130.0` | 35,051 | 35,051, 61 / 21 ms | 37 + 1,418, 96 / 99 ms |
| Chrome, floor `120.0` | 31,425 | 31,425, 48 / 17 ms | 11 + 1,535, 100 / 95 ms |
| PHP, floor `8.3` | 16,090 | 16,090, 33 / 9 ms | 4 + 592, 49 / 46 ms |
| OpenSSL, floor `3.0` | 4,299 | 4,299, 7 / 3 ms | 82 + 165, 13 / 13 ms |
| Those five products, one key each | 168,926 | 136,866, 69 / 69 ms | 148 + 5,760, 493 / 502 ms |

A key with a floor costs about 2.8 µs per row of its product, whatever it returns, because the rule parses each row's bounds; the earlier statement stopped at the `LIMIT`. The read is slower and returns 17 to 27 times fewer rows for these products. Evaluation, which cost 100 to 150 ms and about 54 MiB per item for 35,000 rows (plan, Phase 4 notes), then has that many fewer rows to compare. The cost is paid once per product in a request, because a product has one key.

Measured end to end on the same copy (`serve` built from each commit, one request, viewer API key; time, bytes allocated by the process during the request). The "before" binary is `6ef031b`, without the rule. Every item of the 851 answered the same in both, field for field, except the kernel item, which was over its limit before.

| Request | Before | After |
|---|---|---|
| 1 kernel item, `6.12.0` | 200 in 0.13 s, 57 MiB, `too_many_candidates` | 200 in 0.25 to 0.34 s, 4 MiB, answered (14 cannot evaluate, 2,049 not affected) |
| 50 Firefox items, `140.0.0` to `140.49.0` | 200 in 4.5 s, 2.7 GiB | 200 in 0.20 to 0.24 s, 29 MiB |
| 500 items, 10 large products, 50 versions each | 200 in 19.3 s, 11.4 GiB | 200 in 1.7 to 2.0 s, 1.1 GiB |
| 300 kernel items, `2.0.0` to `6.59.0` | 200 in 2.0 s, 5.1 GiB, all `too_many_candidates` | 200 in 2.0 to 2.2 s, 5.4 GiB, all `too_many_candidates` (the floor is `2.0.0`) |
| 500 Opera items, `100.0` to `599.0` | not measured | 200 in 0.11 s, 41 MiB |

**JIT is off in the snapshot** (`SET LOCAL jit = off`). The planner cannot see how many rows a key holds, so the statement's estimated cost passes PostgreSQL's default JIT thresholds, and compiling its expressions cost more than it saved: 30 to 70 ms for one key, and 0.96 to 1.24 s where a statement of four or five keys also passed the inlining and optimisation thresholds (2.07 s against 0.93 s, and 2.39 s against 0.49 s). The earlier statements pass the same thresholds at a few more keys.

The limits a caller sees are counted in Go as rows arrive, because no single statement sees them all:

| Limit | Counted over | When passed |
|---|---|---|
| 50,000 rows for one item | All sources and name variants that item uses, including a key that reached its limit. For a CPE key with a floor, the rows it returns: stored rows, and one for each CVE's left-out rows (amended 2026-11-10; Sam's decision) | That item is `cannot_evaluate`, `too_many_candidates`; the others are answered |
| 200,000 rows for one request | Every statement | Reading stops; 422 `candidate_limit_exceeded` |
| 128 MiB of row data for one request | Every statement, including each CNA row's variable `versions` array | Same 422 |
| 1,000 ranges for one component in one advisory | Package and CPE rows, including CPE rows the lookup left out and counted, each CNA `versions` entry and each segment it expands to | That advisory is `cannot_evaluate`, `too_many_ranges` |

A partial read cannot say which items lost rows, and a truncated read is exactly how a wrong "not affected" happens, so nothing is answered from one. The 200,000 figure is about twice the rows I expect from a request of a few hundred items, including one package the size of the Linux kernel; none of these limits has been measured on real data (section 13).

Rows are read into memory, the transaction ends, and only then are versions compared, so no database connection is held for the comparison work. Fix validation (section 7) stops at the first candidate that passes, and the range limit keeps its worst case at about a million comparisons per advisory. The comparison loops, including candidate validation, check the 30-second context every 1,000 comparisons, because a context cannot interrupt pure computation. A process runs at most 1 check at a time (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction; 4 before), by the semaphore pattern `argon2Sem` uses, and a request that finds none free gets 503 with `Retry-After`. On the complete ingest one 500-item request over the largest CPE products allocated 3.97 GiB in all and left 605 to 687 MiB resident, and the process shares its container with the worker. Measuring peak memory per check, with the worker running, gates the endpoint's release; the slot count is set from that. The gate also covers the write phase (amended 2026-11-12 after the PR review): the slot is released before the response is written, so a response encoded in memory (tens of megabytes for 500 heavy items, since identical items are evaluated once but each is encoded) is held for up to the 30-second write limit while the next request runs. A cap on the encoded response, or encoding inside the slot, is set from the same measurement. Each item lists at most 100 advisories (amended 2026-12-11: by exploitation priority tier first, then Affected, KEV and score; PLAN.md §16, "Version check priority tiers"; Affected first, then KEV, then score before), with `advisories_truncated` set. Status and counts are always computed over all of them. Each advisory lists at most 20 matched ranges. The handler runs under a 30-second context limit.

The indexes add write cost to the merge's delete-and-reinsert of child rows. Measured on the complete ingest (amended 2026-11-13; plan Phase 4 Step 6, four alternating runs re-merging one week of NVD), the cost was smaller than the variation between identical runs: about 7% fewer merges per minute on average, with the fastest and slowest runs of each case overlapping.

## 10. Authorisation and limits

- **Role:** viewer. It reads only global CVE data. The route is org-scoped so that RBAC, the tier and the org rate limit apply.
- **Route:** `r.With(srv.RequireOrgRole(RoleViewer)).Post("/check", srv.checkComponentsHandler)`, a chi route like the other org routes, with a spec-only registration.
- **Transaction helper:** the behaviour of `withOrgRawTx`, because the query is built from `ecosystem.FoldedNameSQL`, with `sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}` passed to `BeginTx` (section 5). The helper gains that option rather than being copied. `cve_*` and `feed_sync_state` have no RLS, so `withBypassTx` is unnecessary and would widen the transaction's rights. `WorkerTx` is never used from handlers.
- **Not stored or logged:** the components are a picture of what an org runs. Items are neither persisted nor logged by the application. There is no audit entry, as for other read-only routes. (amended 2026-11-12 after the PR review.) The lookup statements carry ecosystems, package names, CPE prefixes and versions as bound parameters, so a PostgreSQL server that logs statements with their parameters (`log_min_duration_statement`, `log_statement`) records them; operators who treat items as sensitive should keep parameter logging off for the application role.
- **Scopes (AUTH-3) later:** when scopes exist, this route gains `cves:read` beside its role check, as one more entry in the `operationAccess` table and one middleware on the route. The response does not change.
- **Rate limits (AUTH-7):** `orgRateLimitMiddleware` already counts a request once regardless of its item count, which is what AUTH-7 asks for batch endpoints. A weekly run of a few hundred components is one or two requests. **Nothing in AUTH-7 has to ship with this.** The per-key bucket and `X-RateLimit-*` headers remain separate work.
- **Cost per request:** because a request counts once, the rate limit does not bound its cost. Section 9 adds a process-wide limit on concurrent checks.

## 11. API contract

```json
{
  "data_complete": true,
  "feeds": [
    {"name": "ghsa", "complete": true, "last_success_at": "2026-11-08T10:00:00Z"},
    {"name": "osv", "complete": true, "last_success_at": "2026-11-08T09:40:00Z"},
    {"name": "nvd", "complete": true, "last_success_at": "2026-11-08T10:15:00Z"}
  ],
  "results": [
    {
      "index": 0,
      "id": "runner-node",
      "status": "affected",
      "reason": null,
      "component": {"kind": "product", "part": "a", "vendor": "nodejs", "product": "node.js", "version": "24.22.0"},
      "data_complete": true,
      "counts": {"affected": 1, "cannot_evaluate": 0, "not_affected": 3, "retracted": 0, "cannot_evaluate_by_reason": {}},
      "advisories": [
        {
          "advisory_id": "CVE-2026-111497",
          "cve_ids": ["CVE-2026-111497"],
          "verdict": "affected",
          "reason": null,
          "fixed_version": "24.22.1",
          "fix_major": "same",
          "fix_ecosystem": null,
          "matched_ranges": [
            {"evidence": "nvd_cpe", "cpe": "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*", "introduced": "23.0.0", "fixed": "24.22.1"}
          ],
          "matched_ranges_total": 1,
          "severity": "HIGH",
          "cvss_v3_score": 7.5,
          "epss_score": 0.01,
          "in_cisa_kev": false
        }
      ],
      "advisories_truncated": false,
      "warnings": [],
      "error": null
    }
  ]
}
```

Scores above illustrate the shape only. `in_cisa_kev` and `epss_score` are nullable: `null` means the record names no CVE to read them from (section 6).

Amended 2026-12-11: the response also carries `priority` on each advisory and item, `priority_epss_threshold`, and `exploit_data` (KEV and EPSS freshness), and the request takes an optional `epss_threshold`. They are not shown in the example above; PLAN.md §16, "Version check priority tiers", and the served OpenAPI document define them.

**Stable values for the CLI and MCP tool:** `results` is in request order, and `index` and `id` identify each item. `advisory_id` works with `GET /cves/{id}`. `status`, `verdict`, `reason`, `evidence`, `warnings` and `error.code` are closed enumerations declared in the spec.

| Field | Values |
|---|---|
| `status` | `affected`, `not_affected`, `unresolved`, `cannot_evaluate`, `no_advisory_found`, `invalid` |
| `verdict` | `affected`, `cannot_evaluate` |
| `reason` | `unknown_version_scheme`, `invalid_version`, `invalid_range`, `commit_ranges_only`, `no_version_bounds`, `cna_cannot_clear`, `cna_indeterminate`, `cna_name_uncertain`, `cna_product_not_mapped`, `data_incomplete`, `distro_package_not_found`, `too_many_candidates`, `too_many_ranges`, `evaluation_failed`, `sdk_version_not_comparable`, `distro_stream_incomplete`, `distro_lists_fixes_only` (item only) |
| `evidence` | `package_range`, `nvd_cpe`, `cna` |
| `fix_major` | `same`, `different`, `unknown`, or `null` when `fixed_version` is `null` |
| `warnings` | `cna_product_not_mapped` |
| `error.code` | `invalid_form` (not exactly one of the three forms), `invalid_ecosystem`, `ecosystem_release_required`, `invalid_purl`, `unsupported_purl_type`, `unsupported_purl_namespace`, `unsupported_repository`, `distro_required`, `distro_not_recognised`, `conflicting_distro`, `invalid_cpe`, `version_required`, `conflicting_version`, `value_too_long`, `invalid_characters` |

`matched_ranges` is capped at 20; `matched_ranges_total` says how many there were. Verdicts and fixes use all of them. A package range carries its stored `ecosystem`; the advisory's `fix_ecosystem` names the ecosystem of the package range that gives `fixed_version`, null when the fix comes from an NVD or CNA range or there is none. `counts.cannot_evaluate_by_reason` maps each reason to its number of advisories (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction).
| `component.kind` | `package`, `product` |

**OpenAPI tests.** `POST /orgs/{org_id}/check` needs:

- `registerCheckSpecOps` in `registerAllSpecOps`, and `roleOp("viewer")` in `operationAccess`, for `TestOpenAPISpec_MatchesRoutes` and `TestOpenAPISecurity_TableCoversEveryOperation`.
- Operation ID `check-components`, default status 200.
- Named Go body types, because `TestOpenAPISpec_SchemaNamesFitGeneratedClients` rejects anonymous names: `CheckRequest`, `CheckItem`, `CheckResults`, `CheckItemResult`, `CheckAdvisory`, `CheckMatchedRange`, `CheckComponent`, `CheckCounts`, `CheckItemError`, `CheckFeedStatus`. A body named `CheckComponentsResponse` would collide with the type a generated client makes for this operation.
- `maxItems:"500"` on `items`, with a test tying it to the handler's constant, as `TestOpenAPISpec_ReplaceItemsCapMatchesHandler` does.
- A request with no body returns 400 for a permitted role, which is what `TestOpenAPISecurity_MatchesEnforcement` needs.
- `openapi.json` and the web `schema.d.ts` regenerated.

**Layout.** A new `internal/check` package holds input parsing and the verdict functions, as pure code with no database. `internal/store/check.go` reads the candidates, `internal/api/check.go` is the handler. `internal/version` gains `CheckSemver`, a way to ask whether an ecosystem needs a release, and the moved range grammar.

## 12. Test data

Golden data already holds real records for most acceptance cases. `testutil.SeedCorpus` does not write feed cursors, so tests that need `data_complete: true` write them with `UpsertFeedSyncState`.

| Case | Input | Expected | Data |
|---|---|---|---|
| Node, affected | CPE `nodejs:node.js`, `24.22.0` | CVE-2026-111497, fixed `24.22.1` | `SeedCorpus` (golden NVD) |
| Node, fixed | same, `24.22.1` | Advisory absent, `not_affected` | `SeedCorpus` + cursors |
| Same, data incomplete | no cursors | `cannot_evaluate`, `data_incomplete` | `SeedCorpus` |
| .NET branches | CPE `microsoft:.net`, `9.0.21` | Fixed `9.0.22`, not `8.0.33` | `SeedCorpus` |
| Distro | `Ubuntu:26.04:LTS` / `php8.5`, `8.5.4-0ubuntu1.4` | The two CVEs, fixed `8.5.4-0ubuntu1.5`; USN with `cve_ids` empty | Three real OSV records added to the golden archive |
| Distro, fixed | same, `8.5.4-0ubuntu1.5` | `not_affected` | Same |
| Distro, wrong name | `php`, then `php8.5-cli` | `cannot_evaluate`, `distro_package_not_found` | Same |
| Multi-branch package | `Packagist` / `drupal/core`, on one branch | Fix from that branch | `SeedCorpus` (`DRUPAL-CORE-2018-002`) |
| Retracted | Package or CPE of a rejected or withdrawn record | Excluded, `counts.retracted` | `SeedCorpus` where a rejected or withdrawn golden record keeps rows; otherwise a targeted patch |
| No comparator | The `Root:*` ecosystem, package and a version from `ROOT-OS-DEBIAN-12-CVE-2025-40110` | `cannot_evaluate`, `unknown_version_scheme` | `SeedCorpus` |
| CNA only | CPE `fastify:fastify`, `5.12.3` and `5.12.6` (`CVE-2026-107832`, not yet analysed by NVD) | Affected, fixed `5.12.6`; then `unresolved`, never Not affected | `SeedCorpus` |
| **CNA must not clear** | CVE-2026-56847 with NVD rows removed, `26.4.0` | `unresolved` | Targeted patch, real CNA values |
| **`changes[]` must not clear** | CVE-2024-7347, `1.27.0`, no NVD rows | `unresolved` | Targeted patch, real CNA values |
| Wildcard blocks NVD's answer | Node CNA `12.0` to `12.*`, NVD rows all Not affected, `12.22.12` | `unresolved`, `cna_indeterminate` | Targeted patch |
| Wildcard runs to the end of its line | CNA `[1.0.0, 2.*)`, `1.5.0` and `3.0.0` | `unresolved`; then no statement | Targeted patch |
| A step to `affected` is kept | CVE-2021-44228 values, `2.14.0`; and an entry first `unaffected` with a step to `affected` | Affected | Targeted patch, real CNA values |
| Entry with no version information | CNA `unspecified`, NVD all Not affected | `not_affected` | Targeted patch |
| Mixed snapshot | A merge commits between two reads | Both reads see one state | Concurrent test on the snapshot helper |
| Copies disagree | MITRE CNA `[1,2)`, NVD relay `[1,3)`, NVD CPE `[1,2)`, `2.5` | Affected | Targeted patch |
| Name the table lacks | `Microsoft` / `.NET 9.0 runtime`, `9.0.20`, NVD not analysed (CVE-2026-70007) | Affected, by the prefix row | Targeted patch, real CNA values |
| Nearby name | `Microsoft` / `ASP.NET Core 9.0` on a CVE with no NVD rows, `.net` CPE | Advisory `cannot_evaluate`, `cna_name_uncertain`; item `unresolved` | Targeted patch |
| Another product of .NET | `Microsoft` / `Microsoft .NET Framework 4.8` on a CVE with no NVD rows, `.net` CPE | No advisory | Targeted patch |
| An unrelated CPE does not count as analysis | Same CVE with one Node CPE row | Same result | Targeted patch |
| The vendor's other CPE does | Same CVE with a `microsoft:asp.net_core` row | No advisory for `.net` | Targeted patch |
| `unknown` first segment | CNA `{1.0, lessThan 3.0, unknown}` with a step to `affected` at 2.0; NVD all Not affected; `1.5` and `2.5` | `cna_indeterminate`; then Affected | Targeted patch |
| Unreadable lower bound | CNA `1.0rc1` to `2.0` under `custom`, NVD all Not affected, `1.5` | `cna_indeterminate` | Targeted patch |
| Unsorted `changes[]` | Same steps in reverse order | Same result as sorted | Table test |
| Wildcard with a change | `{1, lessThan *, affected}`, change to `unaffected` at 2; `1.5`, `2`, `2.5` | Affected; no statement; `cna_indeterminate` | Table test |
| Outer bounds unreadable, inner readable | CVE-2021-44228 values, `2.14.0` | Affected, fixed 2.15.0 | Table test, real CNA values |
| CNA purl with a registry | `pkg:npm/foo?repository_url=...`, range `[1,2)`, public `npm` / `foo` `1.5` | No match | Targeted patch |
| PyPI separators | CNA `pkg:pypi/friendly--bard`, item `friendly-bard` | Matches | Table test |
| Name longer than the index key | Product over 256 characters, same first 256 as another | Only the exact one matches | Targeted patch |
| Range limit counts CNA entries | One CNA row with over 1,000 `versions` entries | `cannot_evaluate`, `too_many_ranges` | Table test |
| CNA package identity | `npm` / `fastify`, `5.12.3` and `5.12.6` | Affected, fixed `5.12.6`; then `unresolved` | `SeedCorpus` |
| Private namespace | `pkg:hex/acme/foo@2.3.0` | `invalid`, `unsupported_purl_namespace` | None |
| Conflicting epochs | `pkg:deb/debian/foo@2:1.0?distro=debian-13&epoch=1` | `invalid`, `conflicting_version` | None |
| Retracted, distro | Distro package whose only record is rejected and keeps rows | `no_advisory_found` | Targeted patch |
| Fix on another major line | Node `20.0.0` against `(, 22.23.4)`; Node `23.1.0` against `[23.0.0, 24.22.1)` | The fix, `fix_major: different` | `SeedCorpus` |
| Candidates a comparator cannot order | CNA Python `1.1rc1` beside numeric bounds | `fixed_version` null | Targeted patch |
| `GIT` only | Hand-built patch | `unresolved`, `commit_ranges_only` | Targeted patch |
| `v` prefix | CPE `nodejs:node.js`, `v24.22.0` | Same as `24.22.0`; `component.version` is `24.22.0` | `SeedCorpus` |
| Exploit data on a distro record | `php8.5` example, with KEV and EPSS on the `CVE-2026-*` rows | `UBUNTU-CVE-*` shows `in_cisa_kev: true`; USN shows `null` | Same three records plus a targeted KEV patch |
| Product with no CNA name | CPE with NVD rows, all Not affected, no table entry, no direct CNA rows | `cannot_evaluate`, `cna_product_not_mapped` | Targeted patch |
| Item limit across sources | CPE item whose CPE and CNA rows together pass the limit, neither alone | `cannot_evaluate`, `too_many_candidates` | Targeted patch, limit lowered by the test |
| Distro depends only on OSV | OSV cursor set, GHSA cursor absent, distro item | `data_complete: true` | `UpsertFeedSyncState` |
| Per-item limit | One package over the limit, one normal item, limit lowered by the test | First `cannot_evaluate`, `too_many_candidates`; second answered | Targeted patch |

Adding three records to the golden archive adds lines to `golden_material_hashes.json` and changes corpus counts. Existing pins must not move.

The verdict functions also get table tests for each row of sections 4.1 to 4.7 and section 7, and purl mapping gets a table test for each row of section 3.2. A break test, run once during implementation, removes the CNA-must-not-clear rule and confirms the two bold cases fail.

## 13. Measure on the first full ingest

- **Go/no-go before the CLI and MCP tools are built on `status`:** the share of items answering `cannot_evaluate`, and of advisories, by reason, and per product for Node, PHP, .NET, nginx, OpenSSL and PostgreSQL. An item is `cannot_evaluate` when any one advisory is. For a long-lived product, one old CVE with a bare `*` row, or one NVD has not analysed, can hold the item there for good, and then "not affected" would be rare in exactly the cases this endpoint is for. The per-advisory verdicts and `counts` still carry the detail. If the rate is high, the roll-up changes before those consumers exist.
- Whether the "several fixes under one `introduced`" shape occurs outside `Root:*` and `GIT`.
- Real row counts per package, to confirm the 50,000 and 200,000 limits.
- Write cost of the new indexes during a backfill. Measured (amended 2026-11-13): smaller than run-to-run variation on the test host (section 9; plan Phase 4 notes, "Index write cost").
- `cve_affected_packages_eco_pkg_idx` is no longer measured: migration 000061 dropped it, since no query compares the raw package name.
- How often a looser CNA rule would be wrong: for CVEs with one product on each side and NVD analysis, how often NVD reports a version at or past the CNA's highest clean bound. The golden data is too small to decide this (section 15).
- Share of CPE lookups blocked by a vulnerable row with no version bounds. In the golden NVD page, 11 of 503 vulnerable rows have `*` and no bounds.
- How many CPE items answer `cna_product_not_mapped` or `cna_name_uncertain`, and for which names. Those are the table rows worth adding.
- How many CVEs carry `packageURL` and have no GHSA or OSV row.

This run happens during implementation, and also confirms the query plans in section 9 on the real corpus.

## 14. Dependency

`github.com/package-url/packageurl-go`, for purl parsing. `dependency-check`, 2026-11-08:

| Check | Result |
|---|---|
| Repository | Not archived; under the `package-url` organisation, which owns the specification |
| Last commit / release | 2026-08-24 / `v0.1.7`, 2026-08-21 |
| Open issues | 7 |
| Known vulnerabilities | None in OSV for this module; none found in search |
| Licence | MIT |
| Transitive dependencies | None |

Verdict: approved. The alternative is about 60 lines of our own parsing. The library is cheap to adopt and handles percent-decoding and type-specific rules the specification defines. `osv-scalibr/purl`, in a module already used here, wraps the same library, so it would add the same dependency.

## 15. Decisions for Sam

Each row gives the strongest argument for the alternative and why the recommendation stands against it.

| Decision | Recommendation | Alternative | Strongest case for the alternative | Why the recommendation stands |
|---|---|---|---|---|
| Distro answers before DATA-3 | Ship without it. Return `advisory_id`, `cve_ids` derived where the ID states it, and exploit data read from those CVEs. | Build DATA-3 first. Or parse only OSV's `upstream` field now. | A `USN-*` record has no CVE, so no KEV signal. One vulnerability counts as two records. An agent cannot start from a CVE ID. Reading `upstream` alone would fix the USN gap with far less than all of DATA-3. | These cost ranking and labels, not verdicts. The same fix appears on the `UBUNTU-CVE-*` record, which does carry its CVE. `upstream` still needs the join designed (DATA-3 itself notes "related" may be right, not "same record"). `cve_ids` takes that data later with no change to the response. |
| The acceptance example naming `php` | Change it to `php8.5`. | Keep `php` and add a table of distro metapackages. | The requirement is the contract, and `php` is the name a person would type. | The version in the example belongs to `php8.5`. As far as I know the binary `php` comes from `php-defaults` with its own numbering (general knowledge, not checked), so a table would compare a version against the wrong package, and needs upkeep per release. |
| A distro name with no rows | `cannot_evaluate`. | `no_advisory_found` with a warning. | A real source package with no advisories is common. Marking it unanswered teaches people to ignore the status, and `no_advisory_found` is already documented as "nothing known". | `dpkg-query` output is binary names in bulk, and a script branches on status. The reason is distinct, so a script can treat it separately. Few distro items are expected here. |
| CNA data can never clear a version | Keep this rule, while keeping every segment that says `affected`. A CVE before NVD analysis stays `cannot_evaluate` after patching. | Trust `defaultStatus: unaffected`. Or clear a version above the highest clean `lessThan`. | NVD's backlog can leave a patched version unanswered for weeks, at the moment someone wants to confirm a patch. Clean bounds are probably right most of the time. | Of the 3 golden records with clean CNA bounds, one product and NVD analysis, one (CVE-2026-56847) would be wrongly cleared. That sample is tiny, so section 13 measures it on a full ingest. The rule can loosen later with data. A wrong clearance cannot be taken back. |
| An indeterminate CNA entry when NVD says Not affected | Cannot evaluate: the batch design's third rule as written. | Let NVD's answer stand when NVD has a bound on that branch. | One old wildcard entry can keep a version unanswered for good, and an NVD bound on the branch is a specific statement. | Both reviewers constructed clean answers from this exception, and its stated need was wrong: maintained Node lines have concrete bounds, and the acceptance CVE's CNA names Brotli. Section 13 measures the cost. |
| A CNA entry with no version information when NVD says Not affected | Does not block, for absent or sentinel values and `git` entries only. An unreadable value is Indeterminate and does block. | Block these too. | The entry does say the product is affected, and the rule says anything unresolved blocks. | The entry is not a range and says nothing about this version. Blocking would keep a long-lived product unanswered for good over one `unspecified` entry, with no way to resolve it. |
| Which copy of the CNA record is used | All of them: `resolveCNAAffected` stores the union. | Keep the highest-priority source. Or read `cve_sources` during checks. | MITRE holds the CNA's own record, so a union can include a stale NVD relay that reports a false Affected or holds back a fix, and the CVE page shows both. | That cost is on the safe side, while a hidden newer copy can cause a wrong clearance. Reading `cve_sources` during checks is far more work per row. || CPE to CNA names | Direct name always, plus a table in code with prefixes. | Caller supplies CNA names. Or NVD only. Or derive the table from CVEs that have both. | A hand table covers only what someone added. Deriving it from co-occurrence would cover the long tail with no upkeep. | A wrong derived pair applies another product's ranges and reports false Affected. Callers should not need CNA spellings. NVD only loses disclosure-day answers. Derivation can be added later behind the same lookup. |
| CNA spellings the table lacks | A row under the vendor containing the name fragment, on a CVE with no NVD row for that vendor, blocks that CVE: `cna_name_uncertain`. | Accept the gap and document it. Or treat a product as cannot-clear unless its whole table is proved complete. | One more lookup, and `.NET Framework` holds back a .NET check. The fragment catches only spellings near the known one. | CVE-2026-70007 is a real case the first table missed. The block lasts only until NVD analyses the CVE. Proving a table complete is not possible. |
| A CPE product with no CNA name | Cannot be cleared: `cannot_evaluate`, `cna_product_not_mapped`. | Answer `not_affected` with a warning. | Products NVD has analysed thoroughly answer `cannot_evaluate` until someone adds a row, and the warning is machine-readable. | A CVE NVD has not analysed is invisible for that product, so `not_affected` would be the wrong answer this design exists to avoid. A status-keyed script misses a warning. |
| CNA package identity for package items | Store `package_key` from `packageURL` and use it. | Leave it out and measure on a full ingest. | One column, one index and one more statement for 1 of 67 golden entries. GHSA usually arrives within days. | CVE-2026-107832 shows the CPE form Affected and the package form clean for the same held record. The verdict code is reused. |
| A fix that may be on another release line | Keep `fixed_version`, and add `fix_major`, which claims only whether the leading number matches. | `null` when the line cannot be shown, the requirement's strict meaning. Or a table of release lines per product. | The requirement says "on the same branch", and a caller reading only `fixed_version` can be told to cross lines. | The bound does clear the advisory, and it is often the only upgrade named: `null` would hide `4.17.21` from a lodash 3.x user. A release-line table needs upkeep per product. This qualifies the requirement, so it needs Sam's acceptance. |
| Read isolation | One `REPEATABLE READ`, read-only snapshot. | Default `READ COMMITTED`, accepting a rare race. | The race needs a merge to commit between two statements on the same CVE, and adds a helper option. | Both reviewers reproduced the mixed read, and it produces a clean answer neither committed state gives. The option is one argument to `BeginTx`. |
| Package items in distro ecosystems depend on OSV only | Yes, narrowing the batch design's two-feed rule. | Keep both feeds. | One rule for all package items is simpler. | GHSA has no distro records, so waiting for it adds nothing and a missing GHSA token would block every distro answer. |
| Stale feeds count as incomplete | Yes, at 7 days without success. | Walk-finished only, with `last_success_at` for callers to judge. | An upstream outage of a week turns every clean answer into `cannot_evaluate` when probably nothing changed, and the caller already has the timestamp. | Seven days is longer than ordinary outages. A status-keyed script gets an honest answer without reading timestamps. The threshold is one constant. |
| CPE row with `*` and no bounds | `cannot_evaluate`, as the requirement says for a missing range. | Affected, NVD's literal meaning. | NVD does say every version, and this design prefers "affected" when it has to choose. | The requirement names a missing range as cannot evaluate. Affected never clears after patching, so it is a permanent alarm no one can act on. `cannot_evaluate` does not clear either. |
| Item cap and limits | 500 items. Limits per item, per request and per advisory, counted across sources (section 9). | 1,000 items. Or total limit only. Or a continuation token for partial reads. | A host SBOM has thousands of components, so a client must split. A total limit alone is simpler. | The requirement sizes a run at a few hundred components, and the CLI can split. Without the per-item limit, one package larger than the total limit could never be answered and would fail every request that names it. A continuation token needs a stable snapshot across requests. Each limit is one constant. |
| Concurrent checks | 4 per process, by the `argon2Sem` pattern; beyond that 503. | Rely on the org rate limit. Or admit requests by weight, per org. | A self-hosted single-tenant install rarely runs two checks at once, so this is code for a future problem. Weighted admission would be fairer in a shared install. | A request counts once against the rate limit whatever it costs, and can hold 128 MiB of row data. The pattern exists and is about ten lines. Four is a starting value, and fairness per org can follow if SaaS needs it. |
| Purl parser | `packageurl-go`. | Our own parser, about 60 lines. | This is a security product and we use a small part of the library. Its normalisation can change under us. | Percent-decoding and per-type rules are where hand-written parsers go wrong. It has no transitive dependencies. A table test for each mapped type shows any behaviour change on upgrade. |

**Decided after the go/no-go run** (amended 2026-11-12 after the Phase 4 go/no-go run; agreed by two independent reviews at Sam's instruction). Not built, each with a counterexample from the reviews: clearing on an unreadable CNA entry when the version's leading number is above every number in the entry (`8.0 and later` with NVD rows `[8.0, 8.5)` would clear `9.1.0`); loosening `cna_cannot_clear` above the CNA's highest clean bound (wrong for 14.1% of NVD-analysed CVEs in the Phase 2 measurement) or on a release line the CNA does not name (`version 0, lessThanOrEqual 3.2.1` and a still-vulnerable `4.0.0`; kernel CNA entries name series such as `6.2` while NVD has affected rows up to `7.2.6`); splitting `cna_cannot_clear` by NVD coverage or by what the CNA stated (all 117 measured advisories were "the CNA stated ranges and the version is outside them", so the split separated nothing); a rule that a nearby row does not block when the same CVE has a name row for the product; and a runtime-against-SDK-range rule for .NET, which needs a measurement first. On the complete ingest, every one of the 117 `cna_cannot_clear` advisories at the six current releases had a name row whose entries stated versions excluding the release, and 84 had no NVD CPE row at all, so for these products `unresolved` is the steady answer until NVD analyses the CVE.

**Checked and left as they are:** failing the whole request for one bad item (simpler for a client, but this route is read-only and one typo should not cost 499 answers); an org-scoped route for global data (a global route would escape RBAC, the tier and the org rate limit); listing Not-affected advisories as proof (the requirement says such an advisory "returns nothing", and counts report them).

Left out, and easy to add later: an item-level "lowest version that clears every advisory", which `fixed_version` per advisory lets the server compute by the section 7 method; CNA `packageName` lookups for package-form items; the CNA `packageURL` field, which the feed does not store.

## 16. Delivery

**Existing data.** There are no existing installs, so no stored data needs rewriting. The first ingest writes `package_key`, the union of CNA copies and `caught_up`.

Two pull requests, then the endpoint is measured on real data before its pull request merges. The first holds the data changes: the migration, `package_key`, the union of CNA copies and the NVD `caught_up` field. A full ingest then runs on that code, and has to, because the same walk under earlier code would set none of them. The second holds the endpoint: `internal/version` additions; `internal/check` with table tests; the store read and its snapshot option; the handler and spec; golden additions. It is built while the ingest runs, and then checked against that database for the go/no-go in section 13. The usual review skills apply when the code exists: `schema-review` for the migration, `security-review` for the route, `pitfall-check`, `plan-check` against `PLAN.md` §9.2. `PLAN.md` §16 and Appendix B gain the endpoint.

The review of the implementation plan must cover the verdict tables in sections 4.1 to 4.7 explicitly. The live feed run in section 13 happens during implementation.

**Not delivered here:** the `cves:read` scope (AUTH-3), and AUTH-7's per-key bucket and headers, as section 10 says. The requirements document's `php` example needs the same edit as section 6.

**Review.** Independent reviews of this design ran on 2026-11-09, with Codex on `gpt-6.1-sol` and `gpt-6-astra` at `xhigh`. The verdict rules in sections 4.3 to 4.7, the snapshot rule in section 5 and the limits in section 9 were rewritten from their findings. A second `gpt-6.1-sol` round covered that rewrite, and its findings changed sections 4.3, 4.5, 4.6, 7 and 9 again. The implementation plan's review then ran the verdict code against test tables on five further cold rounds, and its findings refined the rows in sections 4.3 and 3.4. Its record is `dev/plans/reviews/2026-11-09-version-check-endpoint-plan.plan-review.md`.
