# Affected products from MSRC and Red Hat

> **Date:** 2026-12-22
> **Commits:** on `claude/affected-product-names`, after `claude/cpe-watchlist-matching`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Red Hat's unfixed releases are affected CPEs (PLAN.md Appendix A.2, `cve_affected_cpes`) | `internal/feed/redhat/adapter.go` | The product CPE of each `package_state` entry whose state says it is affected joins those of `affected_release` |
| MSRC's products are names, not CPEs (Appendix A.2, `cve_cna_affected`) | `internal/feed/msrc/adapter.go`, `internal/feed/csaf/parser.go` | `known_affected` products become `CNAAffected` entries: vendor, product name, upper bound. `AffectedCPEs` is empty |
| MSRC's names give way to the CVE record's (§5.1) | `internal/merge/resolve.go` | They are left out when another source's entry has the vendor Microsoft |

## What the feeds send

**MSRC.** The three golden CSAF files and a random sample of 77 of the 11,504 listed files hold no CPE and no `product_identification_helper`. All but 2 of the 1,165 `known_affected` product IDs in the sample are range branches below a `product_name` branch, such as `<10.0.17763.8389`; 24 of them have a link to release notes for a bound, and one the word `Publication`. No lower bound is given. Three old documents in the two samples (CVE-2013-3900, CVE-2020-1195, CVE-2020-17153) have product IDs and no product tree, so their products have no name and are left out.

Microsoft's CVRF API does hold CPEs, in every monthly document since June 2022 and in some products before. They were not used:

- their version is a fixed build, not an affected one, and it belongs to the month: in December 2025 it differs from the CVE's own fixed build in 359 of 1,181 rows;
- many products are not spelled as NVD spells them (`windows_server_2012_R2`), and the Azure Linux ones are malformed (an unescaped colon);
- a document holds a whole month, 1 to 25 MB, and none is per CVE.

**Red Hat.** In a sample of 223 CVEs every `package_state` entry has a product CPE. The states were compared with the CVEs' VEX files: every matched row in "Affected", "Will not fix", "Fix deferred" or "Out of support scope" is `known_affected` there, "Under investigation" is `under_investigation`, and "Not affected" is `known_not_affected` but for one row whose product name is ambiguous. A second sample of 57 CVEs, at package level, had 332 rows in both sources and no contradiction. No sampled record, and none of the 471,019 package states counted in the corpus on 2026-11-13, has a state outside the six known ones.

## Key implementation decisions

- **"Under investigation" does not make a release affected.** Red Hat has made no statement, and its VEX files give the state a status of its own. When Red Hat decides, `changes.csv` lists the CVE, the record is read again, and the CPE enters `material_hash`, so rules fire then. The state stays visible in the fix-status view. In the sample 3 of 223 CVEs had a release with only that state.
- **An unknown state counts as affected,** as in `internal/fixstatus`, and is logged with its CVE. The known states are read in any letter case and spacing when the record is parsed, so the CPEs, the stored enrichment and the fix-status view agree: otherwise a respelled "Not affected", which is half of all states, would make every release it covers affected.
- **A release with one affected package is affected,** whatever its other packages' states. The CPE names the release, not the package.
- **Number of CPEs.** In the sample the states add 1.5 CPEs per CVE on average (median 0, 90th percentile 5, most 12), and the largest total is 37.
- **Fix status does not change.** It reads vendor enrichment, which is built as it was.
- **MSRC's names use the CVE record's form** rather than a column or table of their own: the API, the CVE page, the CLI, the MCP tool, `affected.cpe_product` and the version check already read it. No migration was needed.
- **The merge leaves MSRC's names out beside the record's Microsoft entries.** The records of all 71 sampled CVEs with affected names name Microsoft. For CVE-2026-21510 the record has 22 entries, each with a lower bound, and MSRC 31 without one, because it lists each architecture and edition; the largest MSRC list in the sample has 43. Both together would fill the page and the MCP tool's 20 entries with repeats. CVEs that another CNA numbered are rare in this feed: 2 of the 1,466 its CSAF list shares with the CVRF documents of three months. The two lists are not quite equal: for 8 of 111 sampled CVEs, of 2021 to 2023, MSRC names "Windows RT 8.1" and the record only "Windows 8.1", so that name is lost. The vendor is spelled "Microsoft" in all 121 sampled records that name it.
- **Without a lower bound the version check answers "cannot evaluate" below the bound,** not "affected".

## Stored data and alerts

- **Hash pins moved:** CVE-2025-40110, CVE-2026-27962 and CVE-2026-31938 (Red Hat states), CVE-2025-14174 and CVE-2026-21510 (MSRC names left the CPE list). The other 66 are the same.
- **No back-fill.** A stored row changes when its own feed next sends the record. A merge started by another feed re-reads the stored patch, which still has the names in the CPE list or lacks the states' CPEs. Both feeds send changed records only, so a CVE nobody edits keeps its row until the feed's cursor is cleared.
- **Alerts at the upgrade.** The material hash of such a CVE changes once, and each rule that matches it, on whatever condition, fires once more. For a CPE item of the added Red Hat release that is the alert that was missed; for every other rule it is a repeat. In the samples 151 of 280 Red Hat CVEs gain a release. Nearly every MSRC document changes, and those alerts are all repeats. The upgrade guide has the steps for reading the feeds again and says this.
- **Alerts later.** A release that Red Hat starts or stops giving as affected moves the hash, so each rule that matches the CVE fires again. MSRC's names are not in the hash: a product Microsoft adds to its advisory moves `match_inputs_hash` only, which re-checks the CVE without a repeat.

## Not addressed

- **CPEs for Microsoft products before NVD's analysis.** Microsoft's CVE records carry `cpeApplicability` with version ranges, which the MITRE adapter does not read. Reading it is an owner decision, because it covers every CNA and moves many material hashes.
- **`microsoft:edge_chromium` does not match "Microsoft Edge (Chromium-based)".** That needs a row in the name table of `internal/check/names.go`.
- **Documents that list only `fixed` products** (cloud services Microsoft fixed itself, such as CVE-2026-32194) name no affected product.
