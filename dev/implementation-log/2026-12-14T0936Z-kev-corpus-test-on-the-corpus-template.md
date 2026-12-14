# KEV corpus test on the corpus template

## What was built

| Item | Description |
|---|---|
| `TestCVEs_KEVFieldsOnSeededCorpus` (`internal/api/cves_test.go`) | Uses `testutil.NewCorpusDB(t)`, a private clone of the binary's corpus template, instead of `NewTestDB` plus `SeedCorpus`. |

## Key decisions

- What it asserts, all independent of when the corpus was seeded: KEV fixture fields (`kev_ransomware_use`; `kev_date_added`/`kev_due_date` 2021-12-10/2021-12-24 and 2023-02-16/2023-03-09; absent for CVE-2026-111497) on the list and detail endpoints; the fixed set of five ransomware CVEs, with and without cursor pages (sorted before comparing); the `kev_ransomware_use=false` complement; `kev_added_since` on KEV added dates (2025-12-12, 2025-12-13); 422 locations for invalid values. None is a clock-written column, and nothing is compared with the current time. `listCVEItems` adds no time filter, and `limit=100` covers the corpus.

## Quality checks

| Run | Result | KEV test | Package |
|---|---|---|---|
| `api-u1-p2-before` (Phase 1 tree, 09:32Z) | PASS, 37 cases | 24.73 s (direct seed) | 27.01 s |
| `api-u1-p2-after` (09:33Z) | PASS, 37 cases; `diff-cases` SAME | 20.08 s (template preparation plus clone) | 21.40 s |

The control `TestRoleRecompute_SingleGroup` took 6.32 s, then 5.85 s. All eight tests overlap, so each one's elapsed mostly reflects the seeds running beside it. The KEV test is the binary's only `NewCorpusDB` caller here, so it pays the template's one seed: this is the first-caller comparison.

- **Race** (`api-u1-p2-race3`, `--count 3 --race`): 37 cases × 3, no `DATA RACE`. Per iteration: KEV test 25.89 / 0.60 / 0.65 s; the three direct-seed tests about 26 / 19 / 19.5 s; the control 5.19 / 0.40 / 0.27 s. From iteration 2, the template is prepared and the KEV test only clones it.
- **Break** (`api-u1-break-kev-empty`): `NewTestDB` instead of `NewCorpusDB` → red on every corpus assertion. For example, `cves_test.go:1584: CVE-2021-44228 missing from the list`, `:1629: GET /cves/CVE-2021-44228: got status 404, want 200`, and `:1653: got [], want [CVE-2017-5638 …]`. Undone with the Edit tool; `git diff` shows only the conversion.
- `go vet ./internal/api/`: clean.
