# Cisco CSAF preset and self-identifying User-Agent

> **Date:** 2026-12-12
> **Branch:** `claude/cisco-csaf-preset-00b62c`
> **Plan:** follow-up to the vendor CSAF presets (`dev/plans/2026-12-10-vendor-csaf-feed-presets-design.md`, §7 "Cisco and the User-Agent", which left Cisco out because www.cisco.com refused the feed User-Agent)

## What was built

| Change | File | Description |
|---|---|---|
| User-Agent | `internal/feed/util.go` | `DefaultUserAgent` is `CVErt-Ops/1.0 (+https://github.com/scarson/CVErt-Ops)`, the self-identifying crawler form. Cisco PSIRT confirmed on 2026-12-12 that the 403 came from a site-wide edge rule on www.cisco.com and that an agent with a contact URL or email is accepted. Checked the same day: 403 for the old agent, 200 for the new one. |
| Description fallback | `internal/feed/generic/csaf_patches.go`, `internal/feed/csaf/parser.go` | A CVE none of whose vulnerability entries has a non-blank `description`, `summary` or `details` note takes the document's first non-blank `summary` note when every vulnerability entry of the document is that CVE's, and otherwise its own first non-blank vulnerability `title`. Blank notes are skipped everywhere, because the merge takes the first description it finds, even an empty one. `csaf.DocumentMeta` gains `Notes`. The document content hash covers the summary when a CVE uses it. |
| Preset | `internal/feed/generic/presets/cisco.yaml` | `changes_csv` index at `https://www.cisco.com/.well-known/csaf/changes.csv` (the directory named by Cisco's `provider-metadata.json`; 2,900 rows, unquoted, paths relative to the directory). `document_prefix` pins documents to `/.well-known/csaf/`. |
| Goldens | `internal/feed/generic/testdata/golden/cisco/` | Captured with the new agent: `cisco-sa-vmanage-xss` (one CVE), `cisco-sa-nginx-nov-2026` (five-CVE third-party bulletin) and `cisco-sa-notice` (informational, no vulnerabilities). |
| Docs | `PLAN.md`, `README.md`, `.env.example`, `dev/implementation-pitfalls.md` | Cisco listed with the presets; FEED-27 records Cisco's note layout and that the content hash must cover every input of a patch. |

## Key decisions

- **No per-feed User-Agent override.** Sam ruled it out; Cisco's block was fixed by changing the one default.
- **The version stays the literal `1.0`.** The build version is `main.version` in `cmd/cvert-ops`, which the feed package cannot import, and the Dockerfile does not set it, so it would read `dev`.
- **No personal email in the agent.** The repository is public, so its URL is the contact.
- **Document summary before the vulnerability title for a one-CVE document.** The summary is the advisory's full text; the title is one line. Vendor CSAF descriptions rank below MITRE, NVD, OSV, GHSA, MSRC and Red Hat in the merge, so this text wins only when none of those has a description.
- **Summary in the content hash, only when used.** The walk returns no patches for a document whose hash is unchanged, so a revision to a summary that is a CVE's description would otherwise never reach the merge. A summary no CVE uses stays out of the hash, so revising it emits nothing, and documents whose vulnerabilities carry their own descriptions keep their hashes. A stored document that had no description gets a new hash the next time the walk receives its body (after a re-stamp in the index; a 304 or an unchanged index time skips it), and its patches, now with the summary, are sent once.
- **The summary describes one-CVE documents only.** A bulletin's summary describes all its CVEs (Cisco's nginx bulletin names each CVE's module), and `description_primary` is an alert DSL text field, so as one CVE's description it would let a rule about another CVE match. A CVE in a document with several CVEs, or with a vendor-tracked entry that has no CVE, takes its own vulnerability `title` instead. Because the summary is then stored once per document, like a vulnerability's own note, it needs no size cap; an earlier cap, added when the summary was copied into every CVE, was removed.
- **Within the generic sources, a vendor's shared summary is not ranked below another vendor's CVE-specific text.** The merge orders sources outside its priority lists by name. Doing better needs a description origin on `CanonicalPatch` and a merge change; it matters only while no MITRE, NVD, OSV, GHSA, MSRC or Red Hat description exists, which for a published CVE is the window before publication. Declined in review.
- **No forced re-send of already-ingested documents.** A document stored before this change whose output changes (a title or summary where it had no description, or a blank note now skipped) keeps its content hash, because its vulnerabilities JSON did not change, so the walk does not re-send it. Forcing that would take a converter-version salt in the hash, which is backward compatibility for existing ledgers; the project has no users, and CLAUDE.md requires Sam's approval for any such work. A re-backfill of a dev database (clearing the preset's cursor) picks the new descriptions up. Declined in review.

## Quality checks

- Targeted tests (`internal/feed`, `internal/feed/csaf`, preset, golden and `documentPatches` tests in `internal/feed/generic`, `TestListPresets` and `TestValidateFeeds*` in `cmd/cvert-ops`): pass; the new cases failed first.
- `golangci-lint run --allow-parallel-runners`: 0 issues.
- `CVERTOPS_LIVE_PRESETS=1 go test ./internal/feed/generic/ -run TestLive_PresetsAgainstVendors/cisco`: fetched and merged Cisco's first page (2 patches, both described and scored).
- `go test ./... -count=1 -timeout=600s`: passed at `5cc997e9` (44 packages), and again at `64d7f6de` after three codex review rounds (round 1: 3 of 4 should-fix and 3 nits fixed, 1 declined; round 2: 2 should-fix and 1 nit resolved; round 3: 1 should-fix and 1 nit fixed, 1 declined). An earlier run of `internal/feed/generic` hit the 600 s timeout while Docker's engine was down (HTTP 500, then no pipe); it passed after Docker Desktop was restarted.
