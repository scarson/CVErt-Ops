# Scan reports for the tests of `watchlists items replace`

Unchanged copies of reports in the Trivy repository, `integration/testdata/*.json.golden` at commit `fc4a3ddbc1abd981f8f62b45da8af8f2d21b7750` (2026-12-28), Apache License 2.0, Copyright Aqua Security.

| File here | File there | Holds |
|---|---|---|
| `trivy-npm.json` | `npm.json.golden` | A report that lists every package |
| `trivy-uv.json` | `uv.json.golden` | The same, with the scanned project itself among the packages |
| `trivy-gomod-vulnerable-only.json` | `gomod.json.golden` | A report without `--list-all-pkgs`, which holds the vulnerable packages alone |
| `trivy-npm.cdx.json` | `npm-cyclonedx.json.golden` | The packages of `trivy-npm.json` in CycloneDX |
