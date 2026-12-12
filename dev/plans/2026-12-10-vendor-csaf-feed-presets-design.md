# Vendor CSAF Feed Presets: Design

**Date:** 2026-12-10
**Status:** Draft for review
**Scope:** Add vendor advisory sources (cloud and networking vendors) as built-in presets of the generic feed adapter (`internal/feed/generic`, PLAN.md §3.1 operator-defined feeds), not as one custom adapter per vendor.

## 1. Goal

An operator should be able to turn on a vendor's advisories by naming the vendor, without writing a feed YAML file. Each vendor is a preset: a complete generic feed configuration embedded in the binary. A later admin UI can offer the preset list as a dropdown; this change builds the catalog and a configuration switch, not the UI.

## 2. What each vendor publishes (checked 2026-12-10)

Fetched with the feed User-Agent (`CVErt-Ops/1.0 vulnerability intelligence platform`) unless noted.

| Vendor | Machine-readable source | Fits |
|---|---|---|
| Palo Alto Networks | CSAF directory, `https://security.paloaltonetworks.com/.well-known/csaf/changes.csv` (570 rows, quoted, millisecond timestamps). Documents are CSAF 2.1 `csaf_vex`, one per CVE plus PAN-SA advisories; scores still under `scores[]`. | CSAF `changes.csv` |
| Cisco | CSAF directory, `https://www.cisco.com/.well-known/csaf/changes.csv` (~2,500 rows, unquoted). Cisco's CDN returns 403 to the feed User-Agent and 200 to Go's and curl's default agents. | CSAF `changes.csv`, blocked by User-Agent (see §7) |
| Oracle | No `provider-metadata.json` (404). An RSS 2.0 file, `https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml` (301 to `/a/tech/...`), lists every CSAF document (about 40: quarterly CPUs, monthly CSPUs, out-of-band CVE alerts), one `<item><link>` each. A CPU document is ~5 MB with ~1,700 CVEs. | CSAF via RSS |
| Fortinet | No provider metadata. RSS `https://filestore.fortinet.com/fortiguard/rss/ir.xml` (last 50 advisories) carries each CSAF document URL in `<csaf:link>` (namespace `https://fortiguard.fortinet.com/rss/ns/csaf`). Documents repeat one CVE once per product. | CSAF via RSS (no backfill beyond 50) |
| Siemens ProductCERT | ROLIE JSON feed `https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json` (892 entries, 1.3 MB); entries give the document in `link[rel=self]`, no `content.src`. `changes.csv` returns 403. | CSAF via ROLIE |
| Schneider Electric | CSAF directory `https://www.se.com/.well-known/csaf/changes.csv` (299 rows; mixed timestamp precision; served as `application/octet-stream`). | CSAF `changes.csv` |
| HPE Aruba Networking | CSAF directory `https://csaf.arubanetworking.hpe.com/changes.csv` (119 rows, oldest first, unquoted). | CSAF `changes.csv` |
| CISA ICS (OT advisories, many OT vendors) | ROLIE JSON `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/cisa-csaf-ot-feed-tlp-white.json` (4,029 entries, 4.5 MB, `text/plain`), from CISA's provider metadata. | CSAF via ROLIE |
| Microsoft Azure | Azure CVEs are in MSRC's CSAF advisories, which the built-in `msrc` adapter reads. Azure Linux package data arrives through OSV (`Azure Linux` ecosystem). MSRC's second distribution (`/csaf/vex/`, ~30,000 VEX documents) is not read. | Already covered |
| AWS | ALAS: RSS and `updateinfo.xml` only; not in OSV. Security bulletins: RSS, 30 days. | No (RSS without CSAF) |
| Google Cloud | Security bulletins: Atom with HTML content only. Android, OSS-Fuzz, Chromium, Go already arrive through OSV. | No |
| F5, Juniper, Check Point, Citrix, Ivanti, Ubiquiti, Zyxel, Netgear, Extreme, Arista, SonicWall | HTML, plain RSS without CSAF links, or no list endpoint. | No |

## 3. Adapter change: CSAF document indexes

`format: csaf` today fetches one document from `url`. A vendor publishes hundreds to thousands, so `format: csaf` gains an index kind:

```yaml
format: csaf
csaf:
  index: changes_csv    # document | changes_csv | rolie | rss  (default document)
  link_element: link    # rss only: element holding the document URL
  link_namespace: ""    # rss only: XML namespace of link_element
  document_prefix: ""   # optional: URL prefix every document must start with
  documents_per_page: 25
  patches_per_page: 500
```

- `document` (default): `url` is one CSAF document. Existing behaviour.
- `changes_csv`: `url` is a CSAF directory's `changes.csv` (`path,timestamp`, quoted or not). Paths resolve against the URL's directory.
- `rolie`: `url` is a ROLIE JSON feed. Each entry gives the document in `content.src`, else the `link` with `rel: self`; its time is `updated`.
- `rss`: `url` is an RSS 2.0 file. Each `<item>` gives the document in `link_element` (in `link_namespace` if set); its time is `pubDate`.

All three index kinds produce entries `(document URL, index time)`. Relative references (changes.csv paths) resolve against the index URL as given, never against a redirect target. The resolved URL is the document's identity in the cursor.

### Document ledger

Vendors re-stamp their indexes in bulk (Palo Alto re-stamped 541 of 570 `changes.csv` rows on 2026-12-08; Cisco's 2020 documents carry 2026 times), list late entries with times equal to or older than ones already read (CISA has 257 entries sharing one time), and RSS `pubDate` does not change when a document is revised (Fortinet items from August carry December revisions). A single `(time, URL)` high-water mark misses or repeats documents in each case. The cursor instead holds a ledger, one record per document listed in the index:

```json
{"index": "changes_csv https://.../changes.csv",
 "docs": {"https://.../2026/x.json": {"t": "<index time>", "e": "<ETag>", "m": "<Last-Modified>", "h": "<content hash>", "p": 3}},
 "pass_id": 3,
 "doc": "<URL of a document split across pages>", "doc_hash": "<its content hash>", "offset": 0}
```

Each Fetch:

1. Fetches and parses the index. Entries whose URL is not allowed (see Security) or whose time cannot be read are skipped with a warning. Ledger records for documents no longer listed are dropped, so the ledger stays the size of the index.
2. Chooses candidates among the documents not yet visited in the current pass (ledger `p` differs from `pass_id`). For `changes_csv` and `rolie`, a document is a candidate when its index time differs from the ledger's. For `rss`, whose times do not track revisions, every document is. The pass ends, and `pass_id` advances, when no candidate is left. Without passes, a vendor that re-stamps its whole index before every run would put the same leading documents in front each time, and a run whose budget ran out on them would never reach a changed document behind them.
3. Visits candidates oldest first by (index time, URL). A visit is a conditional GET (`If-None-Match`/`If-Modified-Since` from the ledger's validators); a 304 records the visit without parsing. Otherwise the document is parsed and its content hash (SHA-256 of its `vulnerabilities` JSON and whether it is a draft, first 16 hex digits) compared with the ledger's: an unchanged hash records the visit and emits nothing, so a re-stamp without content changes produces no merges, and a draft published unchanged is merged.
4. Stops after `documents_per_page` visits (default 100), when the page holds `patches_per_page` patches (default 500), or after 90 seconds of visits, whichever comes first; the time limit keeps a slow `rate_limit` from making one page outlast the job. A document with more patches than are left in the page is split: the page takes the next part, the cursor records `doc` and `offset`, and the ledger records the document only once its last part is in a page. The next Fetch resumes that document first, whatever its index time now says (from offset 0 again if its content hash changed).
5. Returns `LastPage` when no candidate remains.

The ingest handler checkpoints the cursor only after it merges the whole page, so a failure (a document fetch error fails the page, as in MSRC) repeats that page.

The ingest handler ends a run on an empty page (a rule the NVD and MITRE adapters also follow: a page that is not the last is never empty). Unchanged documents therefore do not count against `documents_per_page` while the page holds no patch: visits continue for up to 90 seconds. A page still empty then is returned as the last page of the run; its visits are in the ledger, so the next run continues after them. A mass re-stamp of unchanged documents (Palo Alto's 541) takes several runs to work through, at about 90 visits per run.

A cursor whose `index` does not match the configuration's index kind and URL is discarded with a warning, so changing a feed's source starts a full walk.

The first run walks the whole index (backfill). Cisco's ~2,500 documents at 1 request per second take about 42 minutes over several jobs.

### Security

- Document URLs come from the vendor's index, not from the operator. A document URL must use `https`, carry no user information, have the index URL's host and port, and have a path with no dot segments and no percent-encoded `.`, `/` or `\` (a server may decode those into a path the check never saw). A feed may narrow this with `csaf.document_prefix`, compared on the decoded path (CISA's documents share raw.githubusercontent.com with every GitHub repository, so its preset pins `https://raw.githubusercontent.com/cisagov/CSAF/`).
- Every redirect on index and document requests must also stay `https` on the same origin (Oracle's RSS moves from `/docs/tech/` to `/a/tech/docs/` on the same host), and a document's redirect must stay under `document_prefix`, so a document on a shared host cannot send the feed's credentials to another publisher's path. The production client's safeurl dialer still blocks internal addresses underneath this.
- Index and document bodies are read to a 50 MB cap; a body over the cap is an error, not a truncated read (a truncated `changes.csv` would otherwise parse as a shorter index). An index over 100,000 entries, counting unreadable ones, is an error; ROLIE entries are decoded one at a time, so the count bounds memory too.
- The raw payload keeps fields the parser does not model. It is decoded and encoded again before storage, because Postgres `jsonb` rejects text Go's decoder accepts (U+0000, invalid UTF-8, unpaired surrogate escapes) and a failed merge would stop the feed at that document. The generic JSON format's `raw_payload` mapping goes through the same step.
- The ROLIE and RSS parsers use `encoding/json` and `encoding/xml` from the standard library; `encoding/xml` does not fetch external entities or DTDs. RSS link elements match on namespace and local name: Fortinet's items have a plain `<link>`, `<csaf:link>` and `<cvrf:link>`.

### Content-Type

The index fetch does not check Content-Type: vendors serve `changes.csv` as `application/octet-stream`, ROLIE as `text/plain`.

## 4. Patch mapping

- `SourceID` is `<tracking.id>:<CVE ID>`. The merge pipeline treats a `(source_name, source_id)` pair found under another CVE as an advisory that moved, and moves it (`bindAdvisoryToCVE`), so a source ID must name one CVE: Oracle's `cpuoct2026csaf` names 1,739. The tracking ID part keeps a vendor's several documents naming one CVE (Palo Alto's per-CVE VEX and its PAN-SA bulletin) as separate `cve_sources` rows.
- The shared CSAF parser reads `notes[].category` (the CSAF 2.0 field every vendor sample uses), falling back to `type`. Without it no vendor description is read; MSRC's adapter has the same defect and is fixed with it.
- A document without `document.tracking.id` is an error: it is not a CSAF document (an empty JSON object parses).
- Vulnerabilities in one document that repeat a CVE (Fortinet, one per product) become one patch: highest v3 and v4 score, first description, references of all without duplicates.
- Documents with `tracking.status: draft` are skipped.
- The raw payload is `{"document_url", "tracking_id", "vulnerabilities": [...]}` holding the CVE's vulnerability objects as published (not re-encoded, so fields the parser does not model survive). Raw payloads are inserted on every merge and expire under retention (PLAN.md §21); the ledger keeps unchanged documents from being merged again.

Not handled: a revised document that drops a CVE leaves that CVE's row from the earlier revision. Retiring it needs the previous revision's CVE list, which the ledger does not keep.

## 5. Presets

Presets are YAML files embedded with `embed.FS` under `internal/feed/generic/presets/`, each a complete `Config` that passes `Validate`. The feed name is the preset name (`oracle`, `paloalto`, `fortinet`, `siemens`, `schneider`, `hpe-aruba`, `cisa-ics`). Each sets an explicit schedule.

Selection:

- `CVERTOPS_FEED_PRESETS=oracle,paloalto,...` (comma-separated) turns presets on as published. An unknown name is an error reported like an invalid YAML file.
- A YAML file in `CVERTOPS_FEEDS_DIR` with `preset: <name>` starts from that preset and overrides only the fields it sets (its name defaults to the preset's), so an operator can change a schedule without copying the source definition.
- Two feeds with one name (two files, or a file and a preset from the variable) are an error, and the later one is not loaded. Today `LoadDir` keeps both and the adapter factory silently uses the last.

One resolver serves `serve`, `worker` and `validate-feeds`, and works with presets alone (no `CVERTOPS_FEEDS_DIR`). `cvert-ops validate-feeds --list-presets` prints the catalog (name, vendor, index kind, URL).

## 6. Not in this change

- Admin UI dropdown and database-held preset selection.
- MSRC VEX distribution, OpenPGP signature and SHA-512 checks, `provider-metadata.json` discovery (presets pin the index URL), Cisco openVuln API (needs OAuth2 client credentials), affected product extraction from CSAF product trees.

## 7. Cisco and the User-Agent

The generic adapter does not set the project User-Agent (`feed.WrapClientWithUA`); every built-in adapter does, and `feed.DefaultUserAgent`'s comment says it is for all feed requests. This change makes the generic adapter send it. Cisco's CDN refuses that User-Agent (403; Go's and curl's default agents get 200), so there is no Cisco preset. Whether to send a different agent to Cisco is Sam's decision, not part of this change.

**Update, 2026-12-12.** Cisco PSIRT replied that the 403 came from a site-wide edge rule on www.cisco.com and that a User-Agent with a contact URL or email is accepted. `feed.DefaultUserAgent` became `CVErt-Ops/1.0 (+https://github.com/scarson/CVErt-Ops)` for every feed, with no per-feed override, and the `cisco` preset was added (scarson/CVErt-Ops#292, self-identifying User-Agent and cisco preset). Cisco's vulnerabilities carry no description note, so a CVE none of whose vulnerability entries has a non-blank description now takes the document's summary note when every vulnerability entry of the document is that CVE's, and otherwise its own vulnerability title; the summary enters the document content hash only when a CVE uses it. The dated findings above are as they were on 2026-12-10.

## 8. Review

An independent design review (codex, 2026-12-10) found the problems this revision fixes: a tracking ID shared by many CVEs as source ID, descriptions lost to the `notes[].type` field, RSS dates that miss revisions, pages bounded by documents but not patches, mass re-stamps and late entries, redirects outside the document host rule, truncation at the byte cap, lossy raw payloads, duplicate feed names, and empty pages ending a run.
